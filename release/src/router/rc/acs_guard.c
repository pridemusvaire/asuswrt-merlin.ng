/* acs_guard rc binding: runs the pure core (acs_guard_core.c) against real nvram. */
#include "rc.h"
#include "acs_guard.h"

static const char *guard_get(const char *key)
{
	return nvram_safe_get(key);
}

static void guard_set(const char *key, const char *value)
{
	nvram_set(key, value);
}

void acs_guard_migrate(void)
{
	static const struct acs_guard_ops ops = { guard_get, guard_set };

	if (acs_guard_apply(&ops, num_of_wl_if())) {
		logmessage("acs_guard", "5 GHz radios handed to acsd (auto channel, rescan %ss)",
			ACS_GUARD_CS_SCAN_TIMER);
		nvram_commit();
	}
}
