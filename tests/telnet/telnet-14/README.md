Telnet login with no command line before the flow ends: the login
succeeds, the client disconnects right after the post-login banner.
The exchange stays open for the banner, so this pins that finalizing
it at flow end keeps the auth result instead of turning it pending.

  python3 craft.py telnet.pcap   # regenerates the capture
