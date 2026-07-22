package controller

import (
	"strconv"

	corev1 "k8s.io/api/core/v1"

	walgv1 "github.com/ClickHouse/wal-listener/operator/api/v1"
)

// primaryHostConfigKey is the ConfigMap key carrying the streaming primary's
// host. It is deliberately EXCLUDED from the StatefulSet roll-hash (see
// configHash) so a failover re-points it without restarting the receiver pod;
// the live re-target goes through the connect control API instead.
const primaryHostConfigKey = "WAL_LISTENER_PRIMARY_HOST"

// desiredConfigMap renders the per-tenant ConfigMap. It is a pure
// function of spec, mirroring k8s/configmap.template.yaml one-to-one.
func (r *WalReceiverReconciler) desiredConfigMap(wr *walgv1.WalReceiver) *corev1.ConfigMap {
	s := wr.Spec
	data := map[string]string{
		// --- Primary connection ---
		primaryHostConfigKey:        s.Primary.Host,
		"WAL_LISTENER_PRIMARY_PORT": strconv.Itoa(int(orDefaultInt32(s.Primary.Port, 5432))),
		"WAL_LISTENER_PRIMARY_USER": s.Primary.User,
		"WAL_LISTENER_PRIMARY_DB":   "postgres",

		// --- Replication slot ---
		"WAL_LISTENER_SLOT_NAME": s.Primary.SlotName,

		// --- Local storage path (matches the volumeMount in the StatefulSet) ---
		// entrypoint.sh reads this and hands it to the receiver as the
		// positional partial-dir argument.
		"WAL_LISTENER_PARTIAL_DIR": "/var/lib/walg/partials",

		// --- Tuning (image-baked defaults; override per-tenant later) ---
		"WALG_LOG_LEVEL": "NORMAL",
	}

	// --- Option B: control-plane-orchestrated failover control API ---
	// Setting CONTROL_PORT runs the receiver's control HTTP/mTLS server and
	// disables the autonomous push-on-primary-loss (the control plane drives
	// catch-up via /v1/upload, which delivers to S3 — not a push to the standby).
	// Cert paths point at the mounted resource certs.
	if !s.Control.Disabled {
		data["WAL_LISTENER_CONTROL_PORT"] = strconv.Itoa(int(controlPort(wr)))
		// Control server identity = the resource server cert (server-CA-signed,
		// so the CP verifies it against the server CA); client-CA = the resource
		// client CA, so the receiver verifies the CP's client-CA-signed cert.
		data["WAL_LISTENER_CONTROL_TLS_CERT"] = "/etc/walg/tls/control-server.crt"
		data["WAL_LISTENER_CONTROL_TLS_KEY"] = "/etc/walg/tls/control-server.key"
		data["WAL_LISTENER_CONTROL_CLIENT_CA"] = "/etc/walg/tls/client-ca.crt"
		// Pin the CP's client-cert Subject CN on top of CA-chain verification.
		// MANDATORY: the receiver refuses to serve the control API without it, so
		// trust is scoped to the CP's specific identity, not any cert the client
		// CA happens to sign. Set to the identity the CP mints the client cert CN.
		data["WAL_LISTENER_CONTROL_CLIENT_CN"] = s.Control.ClientCN
	}

	// Object storage: WALG_S3_PREFIX is the receiver's primary storage handle —
	// the dr-tail and fallback-archival lanes reuse it (layering their own object-
	// key prefix downstream) and detect_storage requires it, so it is set whenever
	// the S3 destination is configured, not gated on DR delivery. Non-secret config
	// here; the access key id/secret are injected as env from the Secret (see
	// statefulset.go). PoC: static per-timeline keys.
	if s.S3.Prefix != "" {
		data["WALG_S3_PREFIX"] = s.S3.Prefix
		data["AWS_REGION"] = s.S3.Region
		data["AWS_ENDPOINT"] = s.S3.Endpoint
		if s.S3.ForcePathStyle {
			data["AWS_S3_FORCE_PATH_STYLE"] = "true"
		}
	}

	return &corev1.ConfigMap{
		ObjectMeta: objectMeta(wr, configMapName(wr)),
		Data:       data,
	}
}

func orDefaultInt32(v, def int32) int32 {
	if v == 0 {
		return def
	}
	return v
}

func orDefaultString(v, def string) string {
	if v == "" {
		return def
	}
	return v
}
