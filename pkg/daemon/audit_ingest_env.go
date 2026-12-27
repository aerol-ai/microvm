package daemon

import "os"

// auditIngestKeyEnv are the env vars that carry the audit ingest keys. cfg
// holds them from here on.
var auditIngestKeyEnv = []string{"SB_AUDIT_INGEST_TOKEN", "SB_AUDIT_INGEST_TOKEN_PREVIOUS"}

// dropAuditIngestKeysFromEnv takes the audit ingest keys out of sandboxd's
// environment once config.Load has read them (#2059). Either signs worker
// capabilities; in the environment, each process sandboxd starts that
// copies os.Environ() would get it, and so would a read of
// /proc/<pid>/environ. The worker and helper allowlists already leave them
// out; this keeps a future spawn path that forgets one from leaking them.
func dropAuditIngestKeysFromEnv() {
	for _, k := range auditIngestKeyEnv {
		_ = os.Unsetenv(k)
	}
}
