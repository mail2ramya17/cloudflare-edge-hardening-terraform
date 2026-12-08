#!/usr/bin/env bash
# Simulates the automated scanner / credential-file probing traffic the brief mentions,
# plus legitimate traffic, so you can show "block bad, don't break good".
BASE="${1:-http://localhost:8080}"

hit() { printf '%-55s %s\n' "$1 [$2]" "$(curl -s -o /dev/null -w '%{http_code}' -A "$2" "${@:3}" "$BASE$1")"; }

echo "== Probing traffic (should be 403) =="
for p in /.env /.git/config /.aws/credentials /backup.sql /wp-login.php /phpmyadmin/; do
  hit "$p" "Mozilla/5.0"
done
hit "/api/jobs/101" "sqlmap/1.8" -H "Authorization: Bearer token-alice"
hit "/api/jobs/101" "nuclei/3.0" -H "Authorization: Bearer token-alice"
hit "/api/jobs/101?id=1%27%20OR%201=1--" "Mozilla/5.0" -H "Authorization: Bearer token-alice"
hit "/api/jobs/101?q=<script>alert(1)</script>" "Mozilla/5.0" -H "Authorization: Bearer token-alice"

echo; echo "== Legitimate traffic (should be 200) =="
hit "/health" "kube-probe/1.29"
hit "/api/jobs/101" "Mozilla/5.0" -H "Authorization: Bearer token-alice"
hit "/api/admin/users" "Mozilla/5.0" -H "Authorization: Bearer token-admin"

# Optional real tools (install separately):
#   nuclei -u $BASE -tags exposure,config        # see how many templates the WAF stops
#   ffuf -u $BASE/FUZZ -w /usr/share/wordlists/dirb/common.txt -mc all -fc 404
