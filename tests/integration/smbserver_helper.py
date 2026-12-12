"""Tiny impacket SMB2 server for the integration tests (run as a subprocess).
Credentials come from the environment, not argv, so they never show in ps."""
import os
import sys

from impacket import smbserver
from impacket.ntlm import compute_nthash

root, port = sys.argv[1], int(sys.argv[2])
srv = smbserver.SimpleSMBServer(listenAddress="127.0.0.1", listenPort=port)
srv.addShare("CORP", root, "corp data")
srv.addCredential(os.environ["ITEST_SMB_USER"], 1001, "", compute_nthash(os.environ["ITEST_SMB_PASS"]).hex())
srv.setSMB2Support(True)
srv.setLogFile("")
srv.start()
