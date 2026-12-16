# Working together

Use topic branches and pull requests. Keep the default branch usable by both applications. Pin consumers to a reviewed commit. Changes to identity derivation, ALPN or framing need explicit protocol versioning and compatibility tests. Test both applications concurrently and confirm closing one cannot disrupt the other. Keep pairing codes, user data, credentials and machine paths out of source and evidence. Document CPU/build profile, route proof, payload size, direction, integrity and latency distributions separately. No public traffic in default tests.
