#!/usr/bin/env python3
"""Regenerate crates/rootvault-core/data/totp-domains.txt from 2fa.directory.

usage: tools/update-2fa-list.py [totp.json]
Without an argument it downloads https://api.2fa.directory/v3/totp.json.
"""
import datetime
import json
import pathlib
import sys
import urllib.request

SRC = "https://api.2fa.directory/v3/totp.json"
OUT = pathlib.Path(__file__).resolve().parent.parent / "crates/rootvault-core/data/totp-domains.txt"

if len(sys.argv) > 1:
    data = json.loads(pathlib.Path(sys.argv[1]).read_text())
else:
    with urllib.request.urlopen(SRC) as r:
        data = json.load(r)
domains = set()
for _, entry in data:
    for d in [entry["domain"], *entry.get("additional-domains", [])]:
        d = d.strip().lower()
        if d and " " not in d:
            domains.add(d)
head = f"""# Sites that support one-time codes (TOTP), from 2fa.directory ({SRC}), {datetime.date.today()}.
# Data: Copyright (c) 2factorauth and contributors, MIT License
# (https://github.com/2factorauth/twofactorauth/blob/master/LICENSE.md).
# Regenerate with tools/update-2fa-list.py.
"""
OUT.write_text(head + "\n".join(sorted(domains)) + "\n")
print(f"{len(domains)} domains -> {OUT}")
