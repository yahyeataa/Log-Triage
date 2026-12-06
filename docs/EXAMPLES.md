# LogTriage Examples

All examples below run against the synthetic training datasets in `data/raw/`.

## 1. Failed logins timeline (`timeline_failed_logins`)

```bash
python -m logtriage data/raw/auth_sample.csv data/raw/syslog_sample.log --failed-logins --sort timestamp
```

```text
TIMESTAMP            | USER  | IP            | ACTION | STATUS  | SOURCE                     | LINE | MESSAGE                                                           
---------------------+-------+---------------+--------+---------+----------------------------+------+-------------------------------------------------------------------
2026-01-12 09:04:40Z | admin | 198.51.100.42 | login  | failure | data/raw/syslog_sample.log | 1    | password for invalid user admin from 198.51.100.42 port 44120 ssh2
2026-01-12 09:04:50Z | bob   | 198.51.100.42 | login  | failure | data/raw/auth_sample.csv   | 3    | Invalid password attempt 1                                        
2026-01-12 09:04:50Z | bob   | 198.51.100.42 | login  | failure | data/raw/auth_sample.csv   | 4    | Invalid password attempt 2                                        
2026-01-12 14:22:08Z | dana  | 203.0.113.77  | login  | failure | data/raw/auth_sample.csv   | 8    | Account locked after repeated failures                            
2026-01-12 14:22:08Z | admin | 203.0.113.77  | login  | failure | data/raw/auth_sample.csv   | 9    | Unknown SSH public key                                            
2026-01-12 14:22:10Z | dana  | 203.0.113.77  | login  | failure | data/raw/syslog_sample.log | 4    | Account locked after repeated attempts                            
2026-01-12 17:58:10Z | eve   | 192.0.2.88    | login  | failure | data/raw/auth_sample.csv   | 11   | Expired MFA token                                                 
2026-01-12 22:40:05Z | admin | 198.51.100.99 | login  | failure | data/raw/auth_sample.csv   | 13   | Brute force SSH attempt blocked                                   
2026-01-17 14:10:25Z | frank | 203.0.113.19  | login  | failure | data/raw/auth_sample.csv   | 16   | Weekend VPN login denied                                          
2026-01-17 14:10:30Z | frank | 203.0.113.19  | login  | failure | data/raw/syslog_sample.log | 7    | Weekend VPN login denied                                          
```

## 2. Group activity by IP (`group_by_ip`)

```bash
python -m logtriage data/raw/auth_sample.csv data/raw/web_access.json data/raw/syslog_sample.log --group-by ip
```

```text
IP            | INTERNAL | TOTAL | FAILED | FAILED_LOGINS | USERS       | FIRST_SEEN           | LAST_SEEN           
--------------+----------+-------+--------+---------------+-------------+----------------------+---------------------
203.0.113.77  | no       | 5     | 5      | 3             | admin, dana | 2026-01-12 08:15:00Z | 2026-01-12 14:23:00Z
198.51.100.42 | no       | 6     | 4      | 3             | admin, bob  | 2026-01-12 09:04:40Z | 2026-01-12 09:12:03Z
203.0.113.19  | no       | 3     | 3      | 2             | frank       | 2026-01-17 14:10:25Z | 2026-01-17 14:11:30Z
198.51.100.99 | no       | 2     | 2      | 1             | admin       | 2026-01-12 22:40:05Z | 2026-01-12 22:40:10Z
192.0.2.88    | no       | 1     | 1      | 1             | eve         | 2026-01-12 17:58:10Z | 2026-01-12 17:58:10Z
10.0.1.15     | yes      | 5     | 0      | 0             | alice       | 2026-01-12 09:05:12Z | 2026-01-13 08:15:00Z
10.0.2.40     | yes      | 2     | 0      | 0             | frank       | 2026-01-12 19:15:33Z | 2026-01-12 19:16:05Z
172.16.5.10   | yes      | 2     | 0      | 0             | svc_backup  | 2026-01-12 11:20:10Z | 2026-01-12 11:45:19Z
172.16.5.12   | yes      | 2     | 0      | 0             | svc_deploy  | 2026-01-18 11:02:49Z | 2026-01-18 11:03:00Z
192.168.1.50  | yes      | 2     | 0      | 0             | grace       | 2026-01-13 06:30:11Z | 2026-01-13 06:31:00Z
-             | no       | 1     | 0      | 0             | charlie     | 2026-01-12 10:30:05Z | 2026-01-12 10:30:05Z
10.0.1.22     | yes      | 1     | 0      | 0             | charlie     | 2026-01-12 10:30:00Z | 2026-01-12 10:30:00Z
```

## 3. Group activity by user (`group_by_user`)

```bash
python -m logtriage data/raw/auth_sample.csv data/raw/web_access.json data/raw/syslog_sample.log --group-by user
```

```text
USER       | TOTAL | FAILED | FAILED_LOGINS | IPS                                        | FIRST_SEEN           | LAST_SEEN           
-----------+-------+--------+---------------+--------------------------------------------+----------------------+---------------------
admin      | 4     | 4      | 3             | 198.51.100.42, 198.51.100.99, 203.0.113.77 | 2026-01-12 09:04:40Z | 2026-01-12 22:40:10Z
bob        | 5     | 3      | 2             | 198.51.100.42                              | 2026-01-12 09:04:50Z | 2026-01-12 09:12:03Z
frank      | 5     | 3      | 2             | 10.0.2.40, 203.0.113.19                    | 2026-01-12 19:15:33Z | 2026-01-17 14:11:30Z
dana       | 3     | 3      | 2             | 203.0.113.77                               | 2026-01-12 14:22:08Z | 2026-01-12 14:23:00Z
-          | 1     | 1      | 0             | 203.0.113.77                               | 2026-01-12 08:15:00Z | 2026-01-12 08:15:00Z
eve        | 1     | 1      | 1             | 192.0.2.88                                 | 2026-01-12 17:58:10Z | 2026-01-12 17:58:10Z
alice      | 5     | 0      | 0             | 10.0.1.15                                  | 2026-01-12 09:05:12Z | 2026-01-13 08:15:00Z
charlie    | 2     | 0      | 0             | 10.0.1.22                                  | 2026-01-12 10:30:00Z | 2026-01-12 10:30:05Z
grace      | 2     | 0      | 0             | 192.168.1.50                               | 2026-01-13 06:30:11Z | 2026-01-13 06:31:00Z
svc_backup | 2     | 0      | 0             | 172.16.5.10                                | 2026-01-12 11:20:10Z | 2026-01-12 11:45:19Z
svc_deploy | 2     | 0      | 0             | 172.16.5.12                                | 2026-01-18 11:02:49Z | 2026-01-18 11:03:00Z
```

## 4. Off-hours activity (`off_hours`)

```bash
python -m logtriage data/raw/auth_sample.csv --off-hours
```

```text
TIMESTAMP            | REASON       | USER       | IP            | ACTION | STATUS  | SOURCE                   | MESSAGE                        
---------------------+--------------+------------+---------------+--------+---------+--------------------------+--------------------------------
2026-01-12 19:15:33Z | after 18:00  | frank      | 10.0.2.40     | login  | success | data/raw/auth_sample.csv | After-hours maintenance login  
2026-01-12 22:40:05Z | after 18:00  | admin      | 198.51.100.99 | login  | failure | data/raw/auth_sample.csv | Brute force SSH attempt blocked
2026-01-13 06:30:11Z | before 08:00 | grace      | 192.168.1.50  | login  | success | data/raw/auth_sample.csv | Early shift console login      
2026-01-17 14:10:25Z | weekend      | frank      | 203.0.113.19  | login  | failure | data/raw/auth_sample.csv | Weekend VPN login denied       
2026-01-18 11:02:49Z | weekend      | svc_deploy | 172.16.5.12   | login  | success | data/raw/auth_sample.csv | Weekend scheduled deployment   
```

## 5. User and time-window filter (`user_time_window`)

```bash
python -m logtriage data/raw/auth_sample.csv data/raw/web_access.json --user bob --since "2026-01-12 09:00:00" --until "2026-01-12 09:15:00"
```

```text
TIMESTAMP            | USER | IP            | ACTION    | STATUS  | SOURCE                   | LINE | MESSAGE                        
---------------------+------+---------------+-----------+---------+--------------------------+------+--------------------------------
2026-01-12 09:04:50Z | bob  | 198.51.100.42 | login     | failure | data/raw/auth_sample.csv | 3    | Invalid password attempt 1     
2026-01-12 09:04:50Z | bob  | 198.51.100.42 | login     | failure | data/raw/auth_sample.csv | 4    | Invalid password attempt 2     
2026-01-12 09:07:02Z | bob  | 198.51.100.42 | http_post | failure | data/raw/web_access.json | 10   | /api/login                     
2026-01-12 09:07:45Z | bob  | 198.51.100.42 | http_post | success | data/raw/web_access.json | 18   | /api/login                     
2026-01-12 09:12:03Z | bob  | 198.51.100.42 | login     | success | data/raw/auth_sample.csv | 5    | VPN login succeeded after retry
```
