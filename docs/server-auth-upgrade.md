# Upgrading CloudRec Server authentication

This upgrade changes credentials used by the web console, OpenAPI clients and
collectors. Schedule the server and collector upgrade together.

1. Back up the database. Stop the old server replicas and collectors before
   applying the database changes. For a new installation, use the updated
   [initial schema](../db/init.sql). For an existing installation, apply the
   following scripts once to the CloudRec database before starting the new server.
   * [Portal session version](../db/migrations/20261130-portal-sessions.sql)
   * [OpenAPI key ownership](../db/migrations/openapi-key-ownership.sql)
   * [Collector enrollment](../db/migrations/20261130-collector-identity.sql)
2. Start the updated server. Web console users must sign in again once. The
   upgrade keeps their accounts and passwords. If an external configuration
   copied from an older deployment guide sets MyBatis to `StdOutImpl`, remove
   that override or use `org.apache.ibatis.logging.nologging.NoLoggingImpl`.
   SQL parameter logs can contain credentials. A subsequent role or account status
   change invalidates earlier sessions, including after the original role or
   status is restored.
3. Have each OpenAPI integration owner sign in, create a new key in their
   personal settings and update the client. Existing keys must be replaced.
   Clients can continue to use the supported V1 or V2 signing format.
4. Use a collector built from the same revision as the upgraded server. The
   supplied Compose image builds the bundled `/cloudrec/collectors` from that
   source. For standalone installations, publish matching packages to your
   configured HTTPS `collector.bucket.url` before using the console's download
   commands, or install a matching binary directly. Obtain a new enrollment
   credential through the administrator console. Give each independently deployed collector its own
   enrollment credential and private persistent state directory. Platform workers
   within the same installation share that state. Set
   `CLOUDREC_COLLECTOR_STATE_DIR` to a private directory on a persistent volume
   (Unix permissions 0700), writable by the collector service account. By
   default the SDK uses `cloudrec/collector` under the operating system’s user
   configuration directory. Keep the enrollment credential and state across
   restarts. The supplied Compose file mounts the named `collector-state` volume
   for its bundled collector. Preserve this volume when replacing the container.
   If the private state is lost, revoke the old registration and enroll
   again with a fresh credential.
5. Verify that an authorized user can sign in, a client can make a signed
   read using its new key, and each collector completes a collection cycle.
