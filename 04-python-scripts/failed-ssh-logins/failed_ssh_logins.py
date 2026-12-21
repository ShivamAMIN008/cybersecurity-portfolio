"""Find failed SSH login attempts in a Linux auth.log.

Usage:
    python failed_ssh_logins.py /var/log/auth.log
    python failed_ssh_logins.py sample_auth.log --top 5
"""
import argparse
import re
from collections import Counter

# Matches lines such as:
# Dec 21 10:15:01 lab sshd[1234]: Failed password for invalid user admin from 203.0.113.7 port 51122 ssh2
FAILED = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def parse(path):
    ips, users = Counter(), Counter()
    with open(path, encoding="utf-8", errors="replace") as log:
        for line in log:
            match = FAILED.search(line)
            if match:
                ips[match["ip"]] += 1
                users[match["user"]] += 1
    return ips, users


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("logfile")
    parser.add_argument("--top", type=int, default=10, help="how many results to show")
    args = parser.parse_args()

    ips, users = parse(args.logfile)
    print(f"Failed logins: {sum(ips.values())}\n")
    print("Top source IPs:")
    for ip, count in ips.most_common(args.top):
        print(f"  {ip:<16} {count}")
    print("\nTop usernames tried:")
    for user, count in users.most_common(args.top):
        print(f"  {user:<16} {count}")


if __name__ == "__main__":
    main()
