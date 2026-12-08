#!/bin/bash
M=/home/ubuntu/ubuntu_benign_manifest.csv
[ -f $M ] || echo "activity,cycle,start_utc,end_utc,malicious" > $M
for i in $(seq 1 30); do
  s=$(date -u '+%F %T')
  sudo whoami >/dev/null; sudo systemctl status ssh >/dev/null
  sudo journalctl -n 5 >/dev/null; sudo apt-get update -qq >/dev/null 2>&1
  df -h >/dev/null; uptime >/dev/null; ls /var/log >/dev/null
  e=$(date -u '+%F %T')
  echo "routine_admin,$i,$s,$e,0" >> $M
  sleep 20
done
echo done
