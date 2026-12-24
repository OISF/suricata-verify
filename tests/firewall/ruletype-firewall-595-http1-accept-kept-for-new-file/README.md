Tests that a firewall accept granted on one file of an HTTP upload holds for the
rest of the request body when another file opens in a later packet. The accept
must not depend on the new file, and a new file that matches the rule is still
stored.
