/*
 * acs_guard: hand the 5 GHz radios to Broadcom acsd for interference-driven channel
 * selection, once, on the first boot of this firmware. See acs_guard_core.c for why.
 */
#ifndef ACS_GUARD_H
#define ACS_GUARD_H

/* Set once the migration has run; afterwards user channel choices are left alone. */
#define ACS_GUARD_FLAG "acs_guard_v1"

/* acsd's idle-time rescan interval (seconds). Stock 900 caused 21 hops in a day. */
#define ACS_GUARD_CS_SCAN_TIMER "86400"

struct acs_guard_ops {
	const char *(*get)(const char *key);	/* returns "" when unset, never NULL */
	void (*set)(const char *key, const char *value);
};

/* Returns 1 when settings were changed (caller commits), 0 when nothing to do. */
int acs_guard_apply(const struct acs_guard_ops *ops, int num_units);

/* rc entry point: runs acs_guard_apply() against nvram and commits if needed. */
void acs_guard_migrate(void);

#endif /* ACS_GUARD_H */
