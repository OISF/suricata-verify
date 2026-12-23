# Pipelined greeting with a segmented RFC 1929 request

Methods 0, 1 and 2 are followed by an RFC 1929 request split across segments. The greeting must win over BIND/UDP_ASSOCIATE probing, and the partial following message must wait for its remaining bytes. Capture by `../craft.py`.

Redmine: #4965
