# Test

App-layer hook rule that only uses a packet sticky buffer (`ip.dst`) must
not crash when it matches, and must still alert.

Before the fix no stub app inspect engine was set up for such rules, so the
tx inspection dereferenced a NULL `app_inspect` engine.
