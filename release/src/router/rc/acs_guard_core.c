/*
 * acs_guard core (pure, no nvram dependency, unit-tested on the host).
 *
 * Why: congested 5 GHz radios need something that reacts to interference. Broadcom's
 * acsd already does that in FCS mode (driver tx-failure alarms plus chanim airtime),
 * but it only manages radios whose channel is "auto". A pinned 5 GHz radio is never
 * rescued. Its other trigger, an idle-time rescan every acs_cs_scan_timer seconds
 * (stock 900), produced 21 channel hops a day on the RT-AC5300, so we keep the
 * interference trigger and stretch the timer to once a day.
 *
 * Runs once per install (ACS_GUARD_FLAG): a channel the user pins later is respected.
 */
#include <stdio.h>
#include <string.h>
#include "acs_guard.h"

static const char *unit_key(char *buf, size_t len, int unit, const char *name)
{
	snprintf(buf, len, "wl%d_%s", unit, name);
	return buf;
}

int acs_guard_apply(const struct acs_guard_ops *ops, int num_units)
{
	char key[48];
	int unit;

	if (!strcmp(ops->get(ACS_GUARD_FLAG), "1"))
		return 0;

	for (unit = 0; unit < num_units; unit++) {
		/* nband "1" is 5 GHz in Broadcom nvram; 2.4 GHz ("2") keeps its own settings */
		if (strcmp(ops->get(unit_key(key, sizeof(key), unit, "nband")), "1"))
			continue;
		ops->set(unit_key(key, sizeof(key), unit, "chanspec"), "0");
		ops->set(unit_key(key, sizeof(key), unit, "bw"), "0");	/* auto 20/40/80 */
		ops->set(unit_key(key, sizeof(key), unit, "acs_cs_scan_timer"), ACS_GUARD_CS_SCAN_TIMER);
	}

	ops->set(ACS_GUARD_FLAG, "1");
	return 1;
}
