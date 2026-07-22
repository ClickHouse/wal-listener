package controller

// hashEnv drives whether a ConfigMap change rolls the receiver pod. The primary
// target (WAL_LISTENER_PRIMARY_HOST) is deliberately EXCLUDED from the hash: a failover
// re-points the receiver LIVE via the connect control API (preserving
// its fsync frontier), and rolling the pod would reset HighestFsyncdLSN to 0/0
// and wedge the promote fastpath (see hashEnv + doc/walg-failover-primary.md).
// So a primary-host change must NOT roll the pod, while any other env change must.

import "testing"

func TestHashEnv_PrimaryHostExcludedFromRoll(t *testing.T) {
	base := map[string]string{
		"WAL_LISTENER_PRIMARY_HOST": "10.0.0.1",
		"WAL_LISTENER_SLOT_NAME":    "walg_sync",
	}

	// Identical data hashes identically (no spurious roll).
	same := map[string]string{
		"WAL_LISTENER_PRIMARY_HOST": "10.0.0.1",
		"WAL_LISTENER_SLOT_NAME":    "walg_sync",
	}
	if hashEnv(base) != hashEnv(same) {
		t.Fatalf("hash changed for identical env; would roll the pod spuriously")
	}

	// Changing ONLY the primary host must NOT change the hash: the receiver is
	// re-pointed live via the control API, and a pod roll would reset the fsync
	// frontier.
	primaryChanged := map[string]string{
		"WAL_LISTENER_PRIMARY_HOST": "10.0.0.5", // promoted primary
		"WAL_LISTENER_SLOT_NAME":    "walg_sync",
	}
	if hashEnv(base) != hashEnv(primaryChanged) {
		t.Fatalf("hash changed when only WAL_LISTENER_PRIMARY_HOST changed; the pod would roll and reset the fsync frontier")
	}

	// A non-primary env change MUST change the hash so the pod rolls to apply it.
	slotChanged := map[string]string{
		"WAL_LISTENER_PRIMARY_HOST": "10.0.0.1",
		"WAL_LISTENER_SLOT_NAME":    "walg_other",
	}
	if hashEnv(base) == hashEnv(slotChanged) {
		t.Fatalf("hash unchanged when WAL_LISTENER_SLOT_NAME changed; the pod would not roll to apply it")
	}
}
