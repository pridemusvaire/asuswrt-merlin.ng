#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

/*
 * frr_web.c - FRR WebUI Backend Functions
 * AsusWRT-Merlin FRR Integration
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <sys/select.h>
#include <sys/stat.h>
#include <time.h>

#include <bcmnvram.h>
#include <shutils.h>

#include "httpd.h"
#include "frr_web.h"

#define FRR_RUNNING_CONFIG_CMD  "show running-config"
#define FRR_BGP_SUMMARY_CMD     "show bgp summary json"
#define FRR_BFD_PEERS_CMD       "show bfd peers json"
#define FRR_SHOW_IP_ROUTE_CMD   "show ip route json"
#define FRR_SHOW_IPV6_ROUTE_CMD "show ipv6 route json"
#define FRR_SHOW_IP_ROUTE_IPSEC_CMD   "show ip route table 220 json"
#define FRR_SHOW_IPV6_ROUTE_IPSEC_CMD "show ipv6 route table 220 json"
#define FRR_MAX_CAPTURE_SIZE 524288
#define FRR_DAEMON_RETRY_DELAY_SEC 5
#define FRR_DAEMON_TIMEOUT_SEC 2

enum frr_vty_daemon {
	FRR_VTY_ZEBRA,
	FRR_VTY_BGPD,
	FRR_VTY_BFDD,
	FRR_VTY_COUNT
};

static const char *const frr_vty_sockets[FRR_VTY_COUNT] = {
	"/var/run/frr/daemons/zebra.vty",
	"/var/run/frr/daemons/bgpd.vty",
	"/var/run/frr/daemons/bfdd.vty"
};

static const char *const frr_vty_daemons[FRR_VTY_COUNT] = {
	"zebra", "bgpd", "bfdd"
};

struct frr_bgp_cache {
	char neighbors[512];
	char neighbor_as[512];
	char neighbor_desc[768];
	char neighbor_src[512];
	time_t ts;
	int valid;
};

static time_t frr_vtysh_backoff_until = 0;
static struct frr_bgp_cache frr_bgp_cache = {{0}, {0}, {0}, {0}, 0, 0};

struct frr_command_output {
	char *data;
	size_t len;
};

static int frr_daemon_pid_from_file(const char *daemon_name)
{
	char pid_file[128];
	FILE *fp;
	int pid;

	if (!daemon_name || !*daemon_name || strchr(daemon_name, '/'))
		return -1;
	if (!strcmp(daemon_name, "watchfrr"))
		strlcpy(pid_file, "/var/run/frr/watchfrr.pid", sizeof(pid_file));
	else
		snprintf(pid_file, sizeof(pid_file), "/var/run/frr/daemons/%s.pid", daemon_name);

	fp = fopen(pid_file, "r");
	if (!fp)
		return -1;
	if (fscanf(fp, "%d", &pid) != 1 || pid <= 1)
		pid = -1;
	fclose(fp);
	return pid;
}

static int frr_daemon_process_matches(int pid, const char *daemon_name)
{
	char proc_path[64];
	char daemon_path[128];
	struct stat proc_stat;
	struct stat daemon_stat;

	if (pid <= 1 || !daemon_name || !*daemon_name || strchr(daemon_name, '/'))
		return 0;
	snprintf(proc_path, sizeof(proc_path), "/proc/%d/exe", pid);
	snprintf(daemon_path, sizeof(daemon_path), "/usr/sbin/%s", daemon_name);
	if (stat(proc_path, &proc_stat) < 0 || stat(daemon_path, &daemon_stat) < 0)
		return 0;
	return proc_stat.st_dev == daemon_stat.st_dev && proc_stat.st_ino == daemon_stat.st_ino;
}

static int frr_vty_peer_matches_daemon(int fd, enum frr_vty_daemon daemon)
{
	struct ucred credentials;
	socklen_t credentials_len = sizeof(credentials);
	int expected_pid;

	if ((unsigned int)daemon >= FRR_VTY_COUNT ||
	    getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &credentials_len) < 0 ||
	    credentials_len != sizeof(credentials) || credentials.pid <= 1)
		return 0;

	expected_pid = frr_daemon_pid_from_file(frr_vty_daemons[daemon]);
	return credentials.pid == expected_pid &&
	       frr_daemon_process_matches(credentials.pid, frr_vty_daemons[daemon]);
}

static int frr_write_js_string_contents(webs_t wp, const char *value)
{
	const unsigned char *p = (const unsigned char *)(value ? value : "");
	int ret = 0;

	for (; *p; p++) {
		if (p[0] == 0xe2 && p[1] == 0x80 && (p[2] == 0xa8 || p[2] == 0xa9)) {
			ret += websWrite(wp, p[2] == 0xa8 ? "\\u2028" : "\\u2029");
			p += 2;
			continue;
		}
		switch (*p) {
		case '"': ret += websWrite(wp, "\\\""); break;
		case '\'': ret += websWrite(wp, "\\u0027"); break;
		case '\\': ret += websWrite(wp, "\\\\"); break;
		case '/': ret += websWrite(wp, "\\/"); break;
		case '<': ret += websWrite(wp, "\\u003c"); break;
		case '>': ret += websWrite(wp, "\\u003e"); break;
		case '&': ret += websWrite(wp, "\\u0026"); break;
		case '\b': ret += websWrite(wp, "\\b"); break;
		case '\f': ret += websWrite(wp, "\\f"); break;
		case '\n': ret += websWrite(wp, "\\n"); break;
		case '\r': ret += websWrite(wp, "\\r"); break;
		case '\t': ret += websWrite(wp, "\\t"); break;
		default:
			if (*p < 0x20)
				ret += websWrite(wp, "\\u%04x", *p);
			else
				ret += websWrite(wp, "%c", *p);
		}
	}
	return ret;
}

static int frr_write_json_string(webs_t wp, const char *value)
{
	int ret = websWrite(wp, "\"");
	ret += frr_write_js_string_contents(wp, value);
	ret += websWrite(wp, "\"");
	return ret;
}

static int frr_write_json_script(webs_t wp, const char *json)
{
	const unsigned char *p = (const unsigned char *)(json ? json : "null");
	int ret = 0;

	for (; *p; p++) {
		if (p[0] == 0xe2 && p[1] == 0x80 && (p[2] == 0xa8 || p[2] == 0xa9)) {
			ret += websWrite(wp, p[2] == 0xa8 ? "\\u2028" : "\\u2029");
			p += 2;
		} else if (*p == '<')
			ret += websWrite(wp, "\\u003c");
		else if (*p == '>')
			ret += websWrite(wp, "\\u003e");
		else if (*p == '&')
			ret += websWrite(wp, "\\u0026");
		else
			ret += websWrite(wp, "%c", *p);
	}
	return ret;
}

static int frr_socket_wait(int fd, int writing, time_t deadline)
{
	static const char *cached_path = NULL;
	static int checked = 0;
	static const char *const candidates[] = {
		"/usr/bin/vtysh",
		"/usr/sbin/vtysh",
		"/bin/vtysh",
		"/sbin/vtysh",
		"/usr/lib/frr/vtysh",
		NULL
	};
	int i;

	if (checked)
		return cached_path;

	for (i = 0; candidates[i] != NULL; i++) {
		if (access(candidates[i], X_OK) == 0) {
			cached_path = candidates[i];
			break;
		}
	}

	checked = 1;
	return cached_path;
}

static int frr_wait_child_until(pid_t pid, int *wait_status, time_t deadline)
{
	while (1) {
		pid_t rc = waitpid(pid, wait_status, WNOHANG);

		if (rc == pid)
			return 1;

		if (rc < 0) {
			if (errno == EINTR)
				continue;
			return 0;
		}

		if (time(NULL) >= deadline)
			return 0;

		usleep(20000);
	}
}

static int frr_command_capture(const char *cmd, struct frr_command_output *output)
{
	int pipefd[2];
	int nullfd = -1;
	pid_t pid;
	int exit_code = -1;
	int wait_status;
	int sel;
	int timed_out = 0;
	fd_set rfds;
	struct timeval tv;
	char buffer[1024];
	ssize_t bytes_read;
	time_t deadline;
	const char *vtysh;
	char *const *argv;

	if (!cmd || !*cmd || !output)
		return 0;

	if (frr_vtysh_backoff_until > 0 && time(NULL) < frr_vtysh_backoff_until)
		return 0;

	vtysh = frr_vtysh_path();
	if (!vtysh)
		return 0;

	argv = (char *const[]){ (char *)vtysh, "-c", (char *)cmd, NULL };

	memset(output, 0, sizeof(*output));

	if (pipe(pipefd) != 0)
		return 0;

	pid = fork();
	if (pid < 0) {
		close(pipefd[0]);
		close(pipefd[1]);
		return 0;
	}
	if (!frr_vty_peer_matches_daemon(fd, daemon))
		goto fail;

	if (pid == 0) {
		nullfd = open("/dev/null", O_WRONLY);
		if (nullfd >= 0) {
			dup2(nullfd, STDERR_FILENO);
			close(nullfd);
		}
		dup2(pipefd[1], STDOUT_FILENO);
		close(pipefd[0]);
		close(pipefd[1]);
		execv(vtysh, argv);
		_exit(127);
	}

	close(pipefd[1]);
	deadline = time(NULL) + FRR_VTYSH_TIMEOUT_SEC;

	while (1) {
		time_t now = time(NULL);
		int remaining;

		if (now >= deadline) {
			timed_out = 1;
			break;
		}

		remaining = (int)(deadline - now);
		FD_ZERO(&rfds);
		FD_SET(pipefd[0], &rfds);
		tv.tv_sec = remaining;
		tv.tv_usec = 0;

		sel = select(pipefd[0] + 1, &rfds, NULL, NULL, &tv);
		if (sel < 0) {
			if (errno == EINTR)
				continue;
			break;
		}

		if (sel == 0) {
			timed_out = 1;
			break;
		}

		bytes_read = read(pipefd[0], buffer, sizeof(buffer) - 1);
		if (bytes_read < 0) {
			if (errno == EINTR)
				continue;
			break;
		}

		if (bytes_read == 0)
			break;

		if ((output->len + bytes_read) >= FRR_MAX_CAPTURE_SIZE)
			bytes_read = FRR_MAX_CAPTURE_SIZE - output->len - 1;

		if (bytes_read > 0) {
			char *new_buf = realloc(output->data, output->len + bytes_read + 1);
			if (!new_buf)
				break;

			output->data = new_buf;
			memcpy(output->data + output->len, buffer, bytes_read);
			output->len += bytes_read;
			output->data[output->len] = '\0';
		}

		if (output->len >= (FRR_MAX_CAPTURE_SIZE - 1))
			break;
	}

	close(pipefd[0]);

	if (!timed_out && !frr_wait_child_until(pid, &wait_status, deadline))
		timed_out = 1;

	if (timed_out) {
		kill(pid, SIGKILL);
		while (waitpid(pid, &wait_status, 0) < 0 && errno == EINTR)
			;
		free(output->data);
		output->data = NULL;
		output->len = 0;
		frr_vtysh_backoff_until = time(NULL) + FRR_VTYSH_RETRY_DELAY_SEC;
		return 0;
	}

	if (WIFEXITED(wait_status))
		exit_code = WEXITSTATUS(wait_status);

	if (exit_code != 0) {
		free(output->data);
		output->data = NULL;
		output->len = 0;
		frr_vtysh_backoff_until = time(NULL) + FRR_VTYSH_RETRY_DELAY_SEC;
		return 0;
	}

	if (!output->data) {
		output->data = strdup("");
		if (!output->data)
			return 0;
	}

	frr_vtysh_backoff_until = 0;

	return 1;
}

static void frr_command_output_free(struct frr_command_output *output)
{
	if (!output)
		return;

	free(output->data);
	output->data = NULL;
	output->len = 0;
}

static int frr_route_overlay_ready(void)
{
	if (!frr_daemon_running("watchfrr") || !frr_daemon_running("zebra"))
		return 0;

	return 1;
}

static const char *frr_route_proto_name(char code)
{
	switch (code) {
	case 'B':
		return "BGP";
	case 'O':
		return "OSPF";
	case 'R':
		return "RIP";
	case 'I':
		return "ISIS";
	case 'S':
		return "STATIC";
	case 'K':
		return "KERNEL";
	case 'C':
		return "CONNECTED";
	case 'L':
		return "LOCAL";
	default:
		return "DYNAMIC";
	}
}

static int frr_is_route_prefix_token(const char *token)
{
	if (!token || !*token)
		return 0;

	if (strcmp(token, "default") == 0)
		return 1;

	if (strchr(token, '/'))
		return 1;

	return 0;
}

static void frr_copy_trimmed_token(char *dst, size_t dst_len, const char *src)
{
	const char *start;
	const char *end;
	size_t len;

	if (!dst || dst_len == 0) {
		return;
	}

	dst[0] = '\0';
	if (!src || !*src)
		return;

	start = src;
	while (*start && isspace((unsigned char)*start))
		start++;

	end = start;
	while (*end && !isspace((unsigned char)*end) && *end != ',')
		end++;

	len = end - start;
	if (len >= dst_len)
		len = dst_len - 1;

	memcpy(dst, start, len);
	dst[len] = '\0';
}

static void frr_parse_route_details(const char *line, char *nexthop, size_t nexthop_len,
		char *metric, size_t metric_len, char *iface, size_t iface_len)
{
	const char *via;
	const char *connected;
	const char *metric_start;
	const char *slash;
	const char *metric_end;
	const char *comma;

	if (nexthop && nexthop_len > 0)
		nexthop[0] = '\0';
	if (metric && metric_len > 0)
		metric[0] = '\0';
	if (iface && iface_len > 0)
		iface[0] = '\0';

	if (!line || !*line)
		return;

	metric_start = strchr(line, '[');
	if (metric_start) {
		slash = strchr(metric_start, '/');
		metric_end = strchr(metric_start, ']');
		if (slash && metric_end && slash < metric_end) {
			char metric_buf[16];
			size_t len = metric_end - slash - 1;

			if (len >= sizeof(metric_buf))
				len = sizeof(metric_buf) - 1;

			memcpy(metric_buf, slash + 1, len);
			metric_buf[len] = '\0';
			frr_copy_trimmed_token(metric, metric_len, metric_buf);
		}
	}

	via = strstr(line, " via ");
	if (via) {
		const char *iface_start;

		via += 5;
		frr_copy_trimmed_token(nexthop, nexthop_len, via);

		comma = strchr(via, ',');
		if (comma) {
			iface_start = comma + 1;
			while (*iface_start && (isspace((unsigned char)*iface_start) || *iface_start == ','))
				iface_start++;
			frr_copy_trimmed_token(iface, iface_len, iface_start);
		}
		return;
	}

	connected = strstr(line, " is directly connected");
	if (connected) {
		comma = strchr(connected, ',');
		if (comma) {
			const char *iface_start = comma + 1;
			while (*iface_start && (isspace((unsigned char)*iface_start) || *iface_start == ','))
				iface_start++;
			frr_copy_trimmed_token(iface, iface_len, iface_start);
		}
	}
}

static int frr_write_route_origin_object(webs_t wp, const char *var_name, const char *cmd)
{
	struct frr_command_output output;
	char line[512];
	char *cursor;
	struct {
		char prefix[64];
		char proto[16];
		char nexthop[64];
		char metric[16];
		char iface[32];
		int active;
	} routes[256];
	int route_count = 0;
	int i;
	int ret = 0;

	ret += websWrite(wp, "var %s = {\n", var_name);

	if (!frr_route_overlay_ready()) {
		ret += websWrite(wp, "};\n");
		return ret;
	}

	if (!frr_command_capture(cmd, &output)) {
		ret += websWrite(wp, "};\n");
		return ret;
	}

	cursor = output.data;
	while (cursor && *cursor) {
		char *p = line;
		char *line_end = strchr(cursor, '\n');
		char *token_start;
		char *token_end;
		char *prefix;
		char code = '\0';
		int active = 0;
		const char *proto;
		size_t line_len;
		char nexthop[64];
		char metric[16];
		char iface[32];

		if (line_end)
			line_len = line_end - cursor + 1;
		else
			line_len = strlen(cursor);

		if (line_len >= sizeof(line))
			line_len = sizeof(line) - 1;

		memcpy(line, cursor, line_len);
		line[line_len] = '\0';

		if (line_end)
			cursor = line_end + 1;
		else
			cursor += line_len;

		while (*p && isspace((unsigned char)*p))
			p++;

		if (!*p || *p == '\n' || *p == '\r')
			continue;

		if (strncmp(p, "Codes:", 6) == 0 || strncmp(p, "Gateway", 7) == 0)
			continue;

		prefix = NULL;
		while (*p) {
			while (*p && isspace((unsigned char)*p))
				p++;

		ret += frr_write_json_string(wp, prefix_key);
		ret += websWrite(wp, ":[");

			token_start = p;
			while (*p && !isspace((unsigned char)*p) && *p != ',' && *p != '\n' && *p != '\r')
				p++;

			token_end = p;
			if (token_end == token_start)
				continue;

			if (json_object_object_get_ex(route_obj, "protocol", &tmp))
				proto = json_object_get_string(tmp);
			if (json_object_object_get_ex(route_obj, "selected", &tmp))
				active = json_object_get_boolean(tmp) ? 1 : 0;
			if (json_object_object_get_ex(route_obj, "distance", &tmp))
				dist = json_object_get_int(tmp);
			if (json_object_object_get_ex(route_obj, "metric", &tmp))
				metric = json_object_get_int(tmp);
			if (json_object_object_get_ex(route_obj, "uptime", &tmp))
				age = json_object_get_string(tmp);
			if (json_object_object_get_ex(route_obj, "asPath", &tmp))
				aspath = json_object_get_string(tmp);

			/* Expand each nexthop into its own row for ECMP visibility */
			if (json_object_object_get_ex(route_obj, "nexthops", &tmp) &&
			    json_object_is_type(tmp, json_type_array)) {
				int nh_n = json_object_array_length(tmp);

				for (j = 0; j < nh_n; j++) {
					json_object *nh = json_object_array_get_idx(tmp, j);
					json_object *nh_val;
					const char *nh_ip = "";
					const char *nh_iface = "";
					int nh_active = 0;
					int direct = 0;

					if (!nh) continue;

					if (json_object_object_get_ex(nh, "ip", &nh_val))
						nh_ip = json_object_get_string(nh_val);
					if (json_object_object_get_ex(nh, "interfaceName", &nh_val))
						nh_iface = json_object_get_string(nh_val);
					if (json_object_object_get_ex(nh, "active", &nh_val))
						nh_active = json_object_get_boolean(nh_val) ? 1 : 0;
					if (json_object_object_get_ex(nh, "directlyConnected", &nh_val))
						direct = json_object_get_boolean(nh_val) ? 1 : 0;

					/* Skip recursive nexthops — the resolved FIB nexthop appears alongside */
					if (json_object_object_get_ex(nh, "recursive", &nh_val) &&
					    json_object_get_boolean(nh_val))
						continue;

					if (wrote_entry)
						ret += websWrite(wp, ",");

					ret += websWrite(wp, "{\"proto\":");
					ret += frr_write_json_string(wp, proto);
					ret += websWrite(wp, ",\"active\":%d,\"nhactive\":%d,\"nexthop\":",
							active, nh_active);
					ret += frr_write_json_string(wp, nh_ip);
					ret += websWrite(wp, ",\"direct\":%d,\"iface\":", direct);
					ret += frr_write_json_string(wp, nh_iface);
					ret += websWrite(wp, ",\"dist\":%d,\"metric\":%d,\"age\":",
							dist, metric);
					ret += frr_write_json_string(wp, age);
					ret += websWrite(wp, ",\"aspath\":");
					ret += frr_write_json_string(wp, aspath);
					ret += websWrite(wp, "}");

					wrote_entry = 1;
				}
			}

			/* Handle routes without nexthop entries (e.g. blackhole) */
			if (!wrote_entry) {
				ret += websWrite(wp, "{\"proto\":");
				ret += frr_write_json_string(wp, proto);
				ret += websWrite(wp, ",\"active\":%d,\"nhactive\":%d,\"nexthop\":\"\","
						"\"direct\":0,\"iface\":\"\",\"dist\":%d,\"metric\":%d,\"age\":",
						active, active, dist, metric);
				ret += frr_write_json_string(wp, age);
				ret += websWrite(wp, ",\"aspath\":");
				ret += frr_write_json_string(wp, aspath);
				ret += websWrite(wp, "}");
				wrote_entry = 1;
			}
		}

		if (code == '\0' || !prefix)
			continue;

		frr_parse_route_details(line, nexthop, sizeof(nexthop), metric, sizeof(metric), iface, sizeof(iface));

		proto = frr_route_proto_name(code);

		for (i = 0; i < route_count; i++) {
			if (!strcmp(routes[i].prefix, prefix)) {
				if (active)
					routes[i].active = 1;
				if (!routes[i].nexthop[0] && nexthop[0])
					strlcpy(routes[i].nexthop, nexthop, sizeof(routes[i].nexthop));
				if (!routes[i].metric[0] && metric[0])
					strlcpy(routes[i].metric, metric, sizeof(routes[i].metric));
				if (!routes[i].iface[0] && iface[0])
					strlcpy(routes[i].iface, iface, sizeof(routes[i].iface));
				break;
			}
		}

		if (i < route_count)
			continue;

		if (route_count >= 256)
			continue;

		memset(&routes[route_count], 0, sizeof(routes[route_count]));
		strlcpy(routes[route_count].prefix, prefix, sizeof(routes[route_count].prefix));
		strlcpy(routes[route_count].proto, proto, sizeof(routes[route_count].proto));
		strlcpy(routes[route_count].nexthop, nexthop, sizeof(routes[route_count].nexthop));
		strlcpy(routes[route_count].metric, metric, sizeof(routes[route_count].metric));
		strlcpy(routes[route_count].iface, iface, sizeof(routes[route_count].iface));
		routes[route_count].active = active ? 1 : 0;
		route_count++;
	}

	frr_command_output_free(&output);

	for (i = 0; i < route_count; i++) {
		ret += websWrite(wp,
			"\"%s\":{\"proto\":\"%s\",\"active\":%d,\"nexthop\":\"%s\",\"metric\":\"%s\",\"iface\":\"%s\"},\n",
			routes[i].prefix, routes[i].proto, routes[i].active,
			routes[i].nexthop, routes[i].metric, routes[i].iface);
	}

	ret += websWrite(wp, "};\n");
	return ret;
}

static void frr_append_delimited(char *dst, size_t dst_len, const char *value)
{
	size_t used;
	size_t add;

	if (!dst || dst_len == 0 || !value || !*value)
		return;

	used = strlen(dst);
	if (used >= (dst_len - 1))
		return;

	if (used > 0) {
		if (used + 1 >= dst_len)
			return;
		dst[used++] = '>';
		dst[used] = '\0';
	}

	add = strlen(value);
	if (used + add >= dst_len)
		add = dst_len - used - 1;

	memcpy(dst + used, value, add);
	dst[used + add] = '\0';
}

struct frr_neighbor_info {
	char ip[64];
	char asn[32];
	char desc[96];
	char src[64];
};

static int frr_find_neighbor(struct frr_neighbor_info *list, int count, const char *ip)
{
	int i;

	for (i = 0; i < count; i++) {
		if (!strcmp(list[i].ip, ip))
			return i;
	}

	return -1;
}

/* Parse active lines like: neighbor <ip> remote-as <asn>, description, update-source. */
static int frr_extract_bgp_neighbors_from_conf(char *neighbors, size_t neighbors_len,
		char *neighbor_as, size_t neighbor_as_len,
		char *neighbor_desc, size_t neighbor_desc_len,
		char *neighbor_src, size_t neighbor_src_len)
{
	char line[256];
	char *cursor;
	struct frr_neighbor_info entries[64];
	int entry_count = 0;
	int i;
	struct frr_command_output output;

	if (!neighbors || !neighbor_as || !neighbor_desc || !neighbor_src ||
	    neighbors_len == 0 || neighbor_as_len == 0 ||
	    neighbor_desc_len == 0 || neighbor_src_len == 0)
		return 0;

	neighbors[0] = '\0';
	neighbor_as[0] = '\0';
	neighbor_desc[0] = '\0';
	neighbor_src[0] = '\0';

	if (!frr_route_overlay_ready())
		return 0;

	if (!frr_command_capture(FRR_RUNNING_CONFIG_CMD, &output))
		return 0;

	cursor = output.data;
	while (cursor && *cursor) {
		char *p = line;
		char *line_end = strchr(cursor, '\n');
		char ip[64];
		char cmd[32];
		char val[96];
		int idx;
		int i;
		size_t line_len;

		if (line_end)
			line_len = line_end - cursor + 1;
		else
			line_len = strlen(cursor);

		if (line_len >= sizeof(line))
			line_len = sizeof(line) - 1;

		memcpy(line, cursor, line_len);
		line[line_len] = '\0';

		if (line_end)
			cursor = line_end + 1;
		else
			cursor += line_len;

		while (*p && isspace((unsigned char)*p))
			p++;

		if (*p == '\0' || *p == '\n' || *p == '\r' || *p == '!' || *p == '#')
			continue;

		if (strncmp(p, "neighbor", 8) != 0 || !isspace((unsigned char)p[8]))
			continue;

		p += 8;
		while (*p && isspace((unsigned char)*p))
			p++;

		i = 0;
		while (*p && !isspace((unsigned char)*p) && i < (int)(sizeof(ip) - 1))
			ip[i++] = *p++;
		ip[i] = '\0';

		while (*p && isspace((unsigned char)*p))
			p++;

		i = 0;
		while (*p && !isspace((unsigned char)*p) && i < (int)(sizeof(cmd) - 1))
			cmd[i++] = *p++;
		cmd[i] = '\0';

		while (*p && isspace((unsigned char)*p))
			p++;

		if (!*cmd || !*p)
			continue;

		i = 0;
		while (*p && *p != '\n' && *p != '\r' && i < (int)(sizeof(val) - 1))
			val[i++] = *p++;
		val[i] = '\0';

		/* trim trailing spaces */
		for (i = strlen(val) - 1; i >= 0; i--) {
			if (!isspace((unsigned char)val[i]))
				break;
			val[i] = '\0';
		}

		if (!*ip)
			continue;

		idx = frr_find_neighbor(entries, entry_count, ip);
		if (idx < 0) {
			if (entry_count >= 64)
				continue;
			idx = entry_count++;
			memset(&entries[idx], 0, sizeof(entries[idx]));
			strlcpy(entries[idx].ip, ip, sizeof(entries[idx].ip));
		}

		if (!strcmp(cmd, "remote-as")) {
			char *v = val;
			i = 0;
			while (*v && !isspace((unsigned char)*v) && i < (int)(sizeof(entries[idx].asn) - 1))
				entries[idx].asn[i++] = *v++;
			entries[idx].asn[i] = '\0';
		}
		else if (!strcmp(cmd, "description")) {
			strlcpy(entries[idx].desc, val, sizeof(entries[idx].desc));
		}
		else if (!strcmp(cmd, "update-source")) {
			char *v = val;
			i = 0;
			while (*v && !isspace((unsigned char)*v) && i < (int)(sizeof(entries[idx].src) - 1))
				entries[idx].src[i++] = *v++;
			entries[idx].src[i] = '\0';
		}
	}

	frr_command_output_free(&output);

	for (i = 0; i < entry_count; i++) {
		if (!entries[i].asn[0])
			continue;

		frr_append_delimited(neighbors, neighbors_len, entries[i].ip);
		frr_append_delimited(neighbor_as, neighbor_as_len, entries[i].asn);
		frr_append_delimited(neighbor_desc, neighbor_desc_len, entries[i].desc);
		frr_append_delimited(neighbor_src, neighbor_src_len, entries[i].src);
	}

	return strlen(neighbors) > 0;
}

static int frr_get_bgp_neighbors_cached(char *neighbors, size_t neighbors_len,
		char *neighbor_as, size_t neighbor_as_len,
		char *neighbor_desc, size_t neighbor_desc_len,
		char *neighbor_src, size_t neighbor_src_len)
{
	time_t now = time(NULL);

	if (frr_bgp_cache.valid && (now - frr_bgp_cache.ts) <= 2) {
		strlcpy(neighbors, frr_bgp_cache.neighbors, neighbors_len);
		strlcpy(neighbor_as, frr_bgp_cache.neighbor_as, neighbor_as_len);
		strlcpy(neighbor_desc, frr_bgp_cache.neighbor_desc, neighbor_desc_len);
		strlcpy(neighbor_src, frr_bgp_cache.neighbor_src, neighbor_src_len);
		return (neighbors[0] != '\0');
	}

	neighbors[0] = '\0';
	neighbor_as[0] = '\0';
	neighbor_desc[0] = '\0';
	neighbor_src[0] = '\0';

	if (!frr_extract_bgp_neighbors_from_conf(neighbors, neighbors_len,
	    neighbor_as, neighbor_as_len,
	    neighbor_desc, neighbor_desc_len,
	    neighbor_src, neighbor_src_len)) {
		frr_bgp_cache.valid = 0;
		return 0;
	}

	strlcpy(frr_bgp_cache.neighbors, neighbors, sizeof(frr_bgp_cache.neighbors));
	strlcpy(frr_bgp_cache.neighbor_as, neighbor_as, sizeof(frr_bgp_cache.neighbor_as));
	strlcpy(frr_bgp_cache.neighbor_desc, neighbor_desc, sizeof(frr_bgp_cache.neighbor_desc));
	strlcpy(frr_bgp_cache.neighbor_src, neighbor_src, sizeof(frr_bgp_cache.neighbor_src));
	frr_bgp_cache.ts = now;
	frr_bgp_cache.valid = 1;

	return 1;
}

static int frr_bgp_runtime_ready(void)
{
	/*
	 * If FRR stack isn't healthy, avoid showing stale values from NVRAM
	 * or static config; UI should reflect current daemon status.
	 */
	if (!frr_daemon_running("watchfrr"))
		return 0;
	if (!frr_daemon_running("zebra"))
		return 0;
	if (!frr_daemon_running("bgpd"))
		return 0;

	if (!map)
		return websWrite(wp, "null");

	if (!frr_daemon_running("bgpd")) {
		available = 1;
		goto out;
	}
	if (!frr_daemon_capture(FRR_VTY_BGPD, FRR_BGP_SUMMARY_CMD, &output))
		goto out;

	root = json_tokener_parse(output.data);
	frr_command_output_free(&output);

	if (!root || !json_object_is_type(root, json_type_object))
		goto out;

	if (!json_object_object_get_ex(root, "ipv4Unicast", &afi_obj) ||
	    !json_object_is_type(afi_obj, json_type_object))
		goto out;

	if (!json_object_object_get_ex(afi_obj, "peers", &peers_obj) ||
	    !json_object_is_type(peers_obj, json_type_object))
		goto out;

	available = 1;
	json_object_object_foreach(peers_obj, peer_ip, peer_obj) {
		json_object *tmp;
		json_object *peer_info;
		json_object *status;
		const char *state = "Unknown";

		if (!json_object_is_type(peer_obj, json_type_object))
			continue;

		if (json_object_object_get_ex(peer_obj, "state", &tmp)) {
			state = json_object_get_string(tmp);
			if (!state)
				state = "Unknown";
		}

		peer_info = json_object_new_object();
		if (!peer_info)
			continue;
		status = json_object_new_string(state);
		if (status)
			json_object_object_add(peer_info, "status", status);
		if (!strcmp(state, "Established") &&
		    json_object_object_get_ex(peer_obj, "peerUptimeMsec", &tmp) &&
		    json_object_is_type(tmp, json_type_int)) {
			json_object *uptime = json_object_new_int64(json_object_get_int64(tmp) / 1000);
			if (uptime)
				json_object_object_add(peer_info, "uptime", uptime);
		}
		json_object_object_add(map, peer_ip, peer_info);
	}

out:
	if (root)
		json_object_put(root);
	ret = available ? frr_write_json_script(wp,
		json_object_to_json_string_ext(map, JSON_C_TO_STRING_PLAIN)) : websWrite(wp, "null");
	json_object_put(map);
	return ret;
}

static int frr_bfd_runtime_ready(void)
{
	if (!frr_daemon_running("watchfrr"))
		return 0;
	if (!frr_daemon_running("bfdd"))
		return 0;

			if (!*address || !(peer_info = json_object_new_object()))
				continue;

			status = json_object_new_string(frr_ui_string(peer, "status"));
			if (status)
				json_object_object_add(peer_info, "status", status);
			if (json_object_object_get_ex(peer, "uptime", &uptime) &&
			    json_object_is_type(uptime, json_type_int)) {
				json_object *seconds = json_object_new_int64(json_object_get_int64(uptime));
				if (seconds)
					json_object_object_add(peer_info, "uptime", seconds);
			}
			json_object_object_add(map, address, peer_info);
		}
	}
	ret = frr_write_json_script(wp,
		json_object_to_json_string_ext(map, JSON_C_TO_STRING_PLAIN));
	if (root) json_object_put(root);
	json_object_put(map);
	return ret;
}

static int frr_extract_bfd_config_from_conf(char *peer, size_t peer_len,
		char *tx, size_t tx_len,
		char *rx, size_t rx_len)
{
	char line[256];
	char *cursor;
	int in_bfd = 0;
	int found_peer = 0;
	struct frr_command_output output;

	if (!peer || !tx || !rx || peer_len == 0 || tx_len == 0 || rx_len == 0)
		return 0;

	peer[0] = '\0';
	tx[0] = '\0';
	rx[0] = '\0';

	if (!frr_bfd_runtime_ready())
		return 0;

	if (!frr_command_capture(FRR_RUNNING_CONFIG_CMD, &output))
		return 0;

	cursor = output.data;
	while (cursor && *cursor) {
		char *p = line;
		char *line_end = strchr(cursor, '\n');
		size_t line_len;

		if (line_end)
			line_len = line_end - cursor + 1;
		else
			line_len = strlen(cursor);

		if (line_len >= sizeof(line))
			line_len = sizeof(line) - 1;

		memcpy(line, cursor, line_len);
		line[line_len] = '\0';

		if (line_end)
			cursor = line_end + 1;
		else
			cursor += line_len;

		while (*p && isspace((unsigned char)*p))
			p++;

		if (!*p || *p == '\n' || *p == '\r')
			continue;

		if (*p == '!' || *p == '#') {
			if (in_bfd)
				break;
			continue;
		}

		if (!strcmp(p, "bfd")) {
			in_bfd = 1;
			continue;
		}

		if (!in_bfd)
			continue;

		if (!strncmp(p, "peer", 4) && isspace((unsigned char)p[4])) {
			char *value = p + 4;
			while (*value && isspace((unsigned char)*value))
				value++;
			strlcpy(peer, value, peer_len);
			found_peer = (*peer != '\0');
			continue;
		}

		if (!strncmp(p, "transmit-interval", 17) && isspace((unsigned char)p[17])) {
			char *value = p + 17;
			while (*value && isspace((unsigned char)*value))
				value++;
			strlcpy(tx, value, tx_len);
			continue;
		}

		if (!strncmp(p, "receive-interval", 16) && isspace((unsigned char)p[16])) {
			char *value = p + 16;
			while (*value && isspace((unsigned char)*value))
				value++;
			strlcpy(rx, value, rx_len);
			continue;
		}
	}

	frr_command_output_free(&output);
	return found_peer;
}

/* Check if a FRR daemon is running */
int frr_daemon_running(const char *daemon_name)
{
	int pid = frr_daemon_pid_from_file(daemon_name);

	return frr_daemon_process_matches(pid, daemon_name);
}

/* Get daemon uptime in seconds */
unsigned long frr_daemon_uptime(const char *daemon_name)
{
	char pid_file[128];
	struct stat st;
	time_t now;

	if (strcmp(daemon_name, "watchfrr") == 0)
		strlcpy(pid_file, "/var/run/frr/watchfrr.pid", sizeof(pid_file));
	else
		snprintf(pid_file, sizeof(pid_file), "/var/run/frr/daemons/%s.pid", daemon_name);

	if (stat(pid_file, &st) != 0)
		return 0;

	time(&now);
	return (unsigned long)(now - st.st_mtime);
}

/* ASP function: Get FRR enable status */
int ej_get_frr_enabled(int eid, webs_t wp, int argc, char_t **argv)
{
	int enabled = nvram_match("frr_enable", "1") ? 1 : 0;
	return websWrite(wp, "%d", enabled);
}

/* ASP function: Get FRR daemon status as JSON */
int ej_get_frr_daemon_status(int eid, webs_t wp, int argc, char_t **argv)
{
	int frr_enabled = nvram_match("frr_enable", "1");
	int ret = 0;

	ret += websWrite(wp, "{\n");
	ret += websWrite(wp, "  \"frr_enabled\": %d,\n", frr_enabled ? 1 : 0);

	if (frr_enabled) {
		ret += websWrite(wp, "  \"zebra_running\": %d,\n", frr_daemon_running("zebra"));
		ret += websWrite(wp, "  \"bgpd_running\": %d,\n", frr_daemon_running("bgpd"));
		ret += websWrite(wp, "  \"ospfd_running\": %d,\n", frr_daemon_running("ospfd"));
		ret += websWrite(wp, "  \"staticd_running\": %d,\n", frr_daemon_running("staticd"));
		ret += websWrite(wp, "  \"bfdd_running\": %d,\n", frr_daemon_running("bfdd"));
		ret += websWrite(wp, "  \"watchfrr_running\": %d,\n", frr_daemon_running("watchfrr"));
		ret += websWrite(wp, "  \"zebra_uptime\": %lu,\n", frr_daemon_uptime("zebra"));
		ret += websWrite(wp, "  \"timestamp\": %lu\n", (unsigned long)time(NULL));
	} else {
		ret += websWrite(wp, "  \"zebra_running\": 0,\n");
		ret += websWrite(wp, "  \"bgpd_running\": 0,\n");
		ret += websWrite(wp, "  \"ospfd_running\": 0,\n");
		ret += websWrite(wp, "  \"staticd_running\": 0,\n");
		ret += websWrite(wp, "  \"bfdd_running\": 0,\n");
		ret += websWrite(wp, "  \"watchfrr_running\": 0,\n");
		ret += websWrite(wp, "  \"timestamp\": %lu\n", (unsigned long)time(NULL));
	}

	ret += websWrite(wp, "}\n");
	return ret;
}

/* ASP function: Get BGP configuration */
int ej_get_frr_bgp_config(int eid, webs_t wp, int argc, char_t **argv)
{
	char directory[160];
	char path[192];
	char *data;
	char *daemons;
	size_t length;
	json_object *config;
	struct frr_command_output running_output;
	int ret;
	size_t index;
	int read_error = 0;
	strlcpy(directory, nvram_safe_get("frr_config_dir"), sizeof(directory));
	if (!*directory || directory[0] != '/' || strstr(directory, ".."))
		strlcpy(directory, "/jffs/configs/frr", sizeof(directory));
	length = strlen(directory);
	while (length > 1 && (directory[length - 1] == '/' || directory[length - 1] == '.'))
		directory[--length] = '\0';
	if (!strcmp(directory, "/etc")) strlcpy(directory, "/jffs/configs/frr", sizeof(directory));
	snprintf(path, sizeof(path), "%s/frr.conf", directory);
	data = frr_ui_read_file(path);
	if (!data && errno == ENOENT) data = frr_ui_read_file("/etc/frr.conf");
	if (!data && errno != ENOENT) read_error = 1;
	config = frr_ui_parse(data ? data : "");
	if (!config) { free(data); return websWrite(wp, "{\"error\":\"FRR configuration could not be parsed\"}"); }
	if (frr_daemon_running("bgpd") &&
	    frr_daemon_capture(FRR_VTY_BGPD, FRR_RUNNING_CONFIG_CMD, &running_output)) {
		json_object *running = frr_ui_parse(running_output.data);
		if (running) {
			const char *keys[] = {"frr_bgp_enable", "frr_bgp_as", "frr_bgp_networks", "bgp_peers"};
			for (index = 0; index < sizeof(keys) / sizeof(keys[0]); index++) {
				json_object *value;
				if (json_object_object_get_ex(running, keys[index], &value))
					json_object_object_add(config, keys[index], json_object_get(value));
				else
					json_object_object_del(config, keys[index]);
			}
			json_object_put(running);
		}
		frr_command_output_free(&running_output);
	}
	json_object_object_add(config, "exists", json_object_new_boolean(data != NULL));
	if (read_error) frr_ui_set(config, "error", "FRR configuration could not be read safely");
	frr_ui_set(config, "frr_config_dir", directory);
	frr_ui_set(config, "frr_enable", nvram_safe_get("frr_enable"));
	snprintf(path, sizeof(path), "%s/daemons", directory);
	daemons = frr_ui_read_file(path);
	if (!daemons && errno == ENOENT) daemons = frr_ui_read_file("/etc/daemons");
	if (daemons) frr_ui_parse_daemons(config, daemons);
	else if (errno != ENOENT) frr_ui_set(config, "error", "FRR daemon configuration could not be read safely");
	ret = frr_write_json_script(wp,
		json_object_to_json_string_ext(config, JSON_C_TO_STRING_PLAIN));
	json_object_put(config);
	free(data);
	free(daemons);
	return ret;
}

int ej_get_frr_bgp_neighbor_list(int eid, webs_t wp, int argc, char_t **argv)
{
	char *bgp_neighbors = nvram_safe_get("frr_bgp_neighbor");
	char parsed_neighbors[512];
	char parsed_neighbor_as[512];
	char parsed_neighbor_desc[768];
	char parsed_neighbor_src[512];

	if (!frr_bgp_runtime_ready())
		return 0;

	if (*bgp_neighbors)
		return websWrite(wp, "%s", bgp_neighbors);

	/* If BGP daemon is running, try to extract runtime-discovered peers from running config */
	if (frr_daemon_running("bgpd")) {
		if (frr_get_bgp_neighbors_cached(parsed_neighbors, sizeof(parsed_neighbors),
		    parsed_neighbor_as, sizeof(parsed_neighbor_as),
		    parsed_neighbor_desc, sizeof(parsed_neighbor_desc),
		    parsed_neighbor_src, sizeof(parsed_neighbor_src)) > 0)
			return frr_write_js_string_contents(wp, parsed_neighbors);
	}

	return 0;
}

int ej_get_frr_bgp_neighbor_as_list(int eid, webs_t wp, int argc, char_t **argv)
{
	char *bgp_neighbor_as = nvram_safe_get("frr_bgp_neighbor_as");
	char parsed_neighbors[512];
	char parsed_neighbor_as[512];
	char parsed_neighbor_desc[768];
	char parsed_neighbor_src[512];

	if (!frr_bgp_runtime_ready())
		return 0;

	/* Both lists come from runtime or neither does */
	if (frr_daemon_running("bgpd")) {
		if (frr_get_bgp_neighbors_cached(parsed_neighbors, sizeof(parsed_neighbors),
		    parsed_neighbor_as, sizeof(parsed_neighbor_as),
		    parsed_neighbor_desc, sizeof(parsed_neighbor_desc),
		    parsed_neighbor_src, sizeof(parsed_neighbor_src)) > 0)
			return frr_write_js_string_contents(wp, parsed_neighbor_as);
	}

	return 0;
}

int ej_get_frr_bgp_neighbor_desc_list(int eid, webs_t wp, int argc, char_t **argv)
{
	char *bgp_neighbor_desc = nvram_safe_get("frr_bgp_neighbor_desc");
	char parsed_neighbors[512];
	char parsed_neighbor_as[512];
	char parsed_neighbor_desc[768];
	char parsed_neighbor_src[512];

	if (!frr_bgp_runtime_ready())
		return 0;

	if (frr_daemon_running("bgpd")) {
		if (frr_get_bgp_neighbors_cached(parsed_neighbors, sizeof(parsed_neighbors),
		    parsed_neighbor_as, sizeof(parsed_neighbor_as),
		    parsed_neighbor_desc, sizeof(parsed_neighbor_desc),
		    parsed_neighbor_src, sizeof(parsed_neighbor_src)) > 0)
			return frr_write_js_string_contents(wp, parsed_neighbor_desc);
	}

	return 0;
}

int ej_get_frr_bgp_neighbor_src_list(int eid, webs_t wp, int argc, char_t **argv)
{
	char *bgp_neighbor_src = nvram_safe_get("frr_bgp_neighbor_src");
	char parsed_neighbors[512];
	char parsed_neighbor_as[512];
	char parsed_neighbor_desc[768];
	char parsed_neighbor_src[512];

	if (!frr_bgp_runtime_ready())
		return 0;

	if (frr_daemon_running("bgpd")) {
		if (frr_get_bgp_neighbors_cached(parsed_neighbors, sizeof(parsed_neighbors),
		    parsed_neighbor_as, sizeof(parsed_neighbor_as),
		    parsed_neighbor_desc, sizeof(parsed_neighbor_desc),
		    parsed_neighbor_src, sizeof(parsed_neighbor_src)) > 0)
			return frr_write_js_string_contents(wp, parsed_neighbor_src);
	}

	return 0;
}

/* ASP function: Get OSPF configuration */
int ej_get_frr_ospf_config(int eid, webs_t wp, int argc, char_t **argv)
{
	char *ospf_enable = nvram_safe_get("frr_ospf_enable");
	char *ospf_area = nvram_safe_get("frr_ospf_area");
	char *ospf_networks = nvram_safe_get("frr_ospf_networks");
	int ret = 0;

	ret += websWrite(wp, "{\n");
	ret += websWrite(wp, "  \"enabled\": %d,\n", atoi(ospf_enable));
	ret += websWrite(wp, "  \"area\": \"%s\",\n", ospf_area);
	ret += websWrite(wp, "  \"networks\": \"%s\"\n", ospf_networks);
	ret += websWrite(wp, "}\n");

	return ret;
}

/* ASP function: Get BFD configuration */
int ej_get_frr_bfd_config(int eid, webs_t wp, int argc, char_t **argv)
{
	char *bfd_enable = nvram_safe_get("frr_bfd_enable");
	char *bfd_peer = nvram_safe_get("frr_bfd_peer");
	char *bfd_tx = nvram_safe_get("frr_bfd_tx");
	char *bfd_rx = nvram_safe_get("frr_bfd_rx");
	char parsed_peer[64];
	char parsed_tx[16];
	char parsed_rx[16];
	const char *peer_value = bfd_peer;
	const char *tx_value = bfd_tx;
	const char *rx_value = bfd_rx;
	int ret = 0;

	parsed_peer[0] = '\0';
	parsed_tx[0] = '\0';
	parsed_rx[0] = '\0';

	if ((!*bfd_peer || !*bfd_tx || !*bfd_rx) &&
	    frr_extract_bfd_config_from_conf(parsed_peer, sizeof(parsed_peer),
	    parsed_tx, sizeof(parsed_tx), parsed_rx, sizeof(parsed_rx))) {
		if (!*bfd_peer && parsed_peer[0])
			peer_value = parsed_peer;
		if (!*bfd_tx && parsed_tx[0])
			tx_value = parsed_tx;
		if (!*bfd_rx && parsed_rx[0])
			rx_value = parsed_rx;
	}

	ret += websWrite(wp, "{\n");
	ret += websWrite(wp, "  \"enabled\": %d,\n", atoi(bfd_enable));
	ret += websWrite(wp, "  \"peer\": ");
	ret += frr_write_json_string(wp, peer_value);
	ret += websWrite(wp, ",\n  \"tx\": ");
	ret += frr_write_json_string(wp, tx_value);
	ret += websWrite(wp, ",\n  \"rx\": ");
	ret += frr_write_json_string(wp, rx_value);
	ret += websWrite(wp, "\n");
	ret += websWrite(wp, "}\n");

	return ret;
}

int ej_get_frr_route_origin_array(int eid, webs_t wp, int argc, char_t **argv)
{
	int ret = 0;

	ret += websWrite(wp, "var frr_route_overlay_enabled = %d;\n", frr_route_overlay_ready() ? 1 : 0);
	ret += frr_write_route_origin_object(wp, "frr_route_origin_v4", FRR_SHOW_IP_ROUTE_CMD);
	ret += frr_write_route_origin_object(wp, "frr_route_origin_v6", FRR_SHOW_IPV6_ROUTE_CMD);

	return ret;
}
