## Part 1

I checked the problems inside the image through the Mac terminal. After that I made the fixed version and went through the process of comparing them again while checking it.

Things I found out while doing it:
- At 08:23 the first build of the original file failed at line 10. The error was `E: Package 'netcat' has no installation candidate`, and it was shown like that because netcat is now only a virtual package.
- Docker also showed 3 `SecretsUsedInArgOrEnv` warnings for line 5, 6 and 7 during the build.
- To test the other problems, I changed netcat to netcat-openbsd. When I did that it was built as acme-vuln and the size came out as 1.78GB.
- The fixed image acme-hardened was built and the secret warnings also went away.

### Issues
| # | Line | Issue Type | Risk Description | MITRE ATT&CK | Corrected Line |
|---|---|---|---|---|---|
| 1 | 1 | Base image version is not pinned | `python:latest` changes as time goes. When I built it, Python 3.15.2 on a new Debian came in, and because of that the build was broken by netcat. Also if the original image gets hacked, it will just come in as it is on the next build. | T1195.002 Compromise Software Supply Chain | `FROM python:3.15.2-slim` |
| 2 | 5 | Password in build arg | `ARG DB_PASSWORD=SuperSecret123!` stays in the image history. When I ran `docker history --no-trunc acme-vuln`, `DB_PASSWORD=SuperSecret123!` was shown 3 times. Anyone who gets the image can see it. | T1552.007 Unsecured Credentials: Container API | Deleted. The password should be given as a secret when it runs (Part 2). After fixing, grep on the history gave 0. |
| 3 | 6, 7 | Secret values in ENV | `docker inspect acme-vuln` showed `DB_PASSWORD=SuperSecret123!` and `API_KEY=sk_live_51H8xyz...` just as it is. Any process in the container can read them with env, and it is a live key that is actually used. | T1552.007 Unsecured Credentials: Container API | Deleted both. I only left `ENV APP_ENV=production` because it is not a secret. |
| 4 | 29, 30 | Secret file is inside the image and everyone can read it | secrets.env was `-rw-r--r-- root root`, so all users can read it. And even if it is deleted in a later layer, it still stays in the old layer. | T1552.001 Unsecured Credentials: Credentials In Files | Deleted both lines. This file should not be copied into the image and should be connected when it runs. |
| 5 | 25 | `chmod -R 777 /app` | app.py was `-rwxrwxrwx`. If someone comes in through the app, they can change the code and keep staying. | T1554 Compromise Host Software Binary | `COPY --chown=root:root --chmod=644 requirements.txt app.py /app/` - when I tried `echo hack >> /app/app.py` as the app user, `Permission denied` came out. |
| 6 | no USER line | Runs as root | `docker run --rm acme-vuln id` showed `uid=0(root)`. If there is an escape bug, the attacker is already root so it becomes much worse. | T1611 Escape to Host | `RUN useradd --uid 10001 --no-create-home jae` and `USER jae`. Now id shows `uid=10001(jae)`. |
| 7 | 10-18 | Packages that the app does not use | The app is just a python http server. But when I looked with which, there were sudo, vim, telnet, nc, git and gcc inside. These are basically tools for the attacker. They can get something with nc/curl and compile an exploit with gcc. | T1105 Ingress Tool Transfer, T1027.004 Compile After Delivery | Deleted the whole apt-get block. After fixing, which did not find any of them. |
| 8 | 10 | No `--no-install-recommends` | Without this, apt also installs the recommended packages, so there are more binaries that can have a privilege escalation bug. This is also one of the reasons why the image was 1.78GB. | T1068 Exploitation for Privilege Escalation | My app does not need apt at all, so I removed it. If a package is needed I will use `apt-get install -y --no-install-recommends <pkg> && rm -rf /var/lib/apt/lists/*` |
| 9 | 32-35 | Unneeded ports exposed (22, 80, 443, 5432) | app.py only listens on 8000. Having SSH and Postgres ports on the app image does not make sense, and someone can publish it by mistake. It also helps the attacker who is scanning. | T1046 Network Service Discovery | Only `EXPOSE 8000`. Now inspect shows `{"8000/tcp":{}}`. |
| 10 | no HEALTHCHECK | No health check | inspect showed `healthcheck=null`. Even if the app stops, Docker keeps saying it is running and nobody restarts it. | T1499 Endpoint Denial of Service | Added a HEALTHCHECK that checks 8000 with python - I used python because I deleted curl. After about 40 seconds the container became healthy. |

### Before and after
| Check | acme-vuln | acme-hardened |
|---|---|---|
| user | uid=0(root) | uid=10001(jae) |
| secrets in inspect | DB_PASSWORD, API_KEY | none |
| DB_PASSWORD in history | 3 | 0 |
| app.py permission | -rwxrwxrwx | -rw-r--r-- (root) |
| extra tools | sudo, vim, telnet, nc, git, gcc | none |
| exposed ports | 22, 80, 443, 5432, 8000 | 8000 |
| healthcheck | null | healthy |
| size | 1.78GB | 223MB |

## Part 2

First I ran the original compose stack on my Mac and checked the problems one by one inside the containers. After that I copied it to a new folder, fixed it one by one, and ran it again every time to see if it still works. A lot of things broke while fixing, so I wrote down what happened.

Things I changed only to run it on my Mac (not security fixes):
- The original has `/app/data:/app/data`, but my Mac does not have an `/app` folder, so I used `./appdata:/app/data` for testing.
- Port 443 on my Mac was already used by another container (`single-node-wazuh.dashboard-1`), so I used `8443:443` for testing. The submitted file is back to `443:443`.

Things I found out while running the original:
- At 08:29 the database did not start. `image: postgres` pulled `PG_MAJOR=19`, and the log said `Error: in 18+, these Docker images are configured to store database data in a format ...`. I deleted the volume and tried again but the same error came out, so it was not an old data problem. When I changed it to `postgres:17` at 08:35 it started. It is the same kind of problem as `python:latest` in Part 1.
- Docker Compose also showed `the attribute version is obsolete, it will be ignored` every time.

### Security improvements
| CIS Control # | Title | Current State | Risk | Remediated Compose Snippet | Priority |
|---|---|---|---|---|---|
| 5.5 | Do not use privileged containers | app has `privileged: true`. Inside app, `CapEff` was `000001ffffffffff` (all capabilities), 167 devices were shown (web had 15), and mount came out as `MOUNT_OK`. Docker also added `label=disable` by itself. | If the app gets hacked, the attacker gets almost root power on the host side. Mount works and host devices are shown, and this is the start of escapes like the cgroup release_agent one in Part 3. | Deleted `privileged: true`. After that `CapEff` became `00000000a80425fb`, 15 devices, and mount gave `permission denied`. | P1 |
| 5.4, 5.26 | Restrict Linux capabilities / block getting more privileges | All three services had `capdrop=[] secopt=[]`. web and app were running as `uid=0(root)` with the default capabilities. | Even without privileged, root with default capabilities can change the owner of any file and change users. It can also get more privileges with setuid programs. | `no-new-privileges:true` and `cap_drop: [ALL]` on all three. app does not need anything. web needs `CHOWN, SETGID, SETUID`, and db needs `DAC_READ_SEARCH` on top of that. | P1 |
| Secrets management (CIS 4.10 / NIST) | Do not keep the DB password in plain text | `POSTGRES_PASSWORD=SuperSecret123!` was in compose and it was shown in `docker inspect`. app also had `DB_PASSWORD=SuperSecret123!`, so the same password is used in two places. | Anyone who can read the compose file or run docker inspect gets the DB password. Because it is reused, if it leaks once the DB is open. | `POSTGRES_PASSWORD_FILE=/run/secrets/db_password`, `secrets: [db_password]`, and a `secrets:` block at the bottom that points to `./secrets/db_password.txt` (mode 600, not in git). Now inspect only shows the file path. | P1 |
| Secrets management (CIS 4.10 / NIST) | Do not keep the API key / secret key in env, turn off debug in production | `env` inside app showed `API_KEY=sk_live_...`, `SECRET_KEY=django-insecure-changeme` (default value), and `DEBUG=true` even though `APP_ENV=production`. | The real API key can be stolen with one `env` command. The default secret key can be guessed, and debug can show internal info on error pages. | `API_KEY_FILE` / `SECRET_KEY_FILE` from secrets, a new random secret key (`openssl rand -hex 32`), and `DEBUG=false`. | P1 |
| 5.30 | Do not use the default network / network segmentation | web, app and database were all on `compose-vuln_default`. When I connected from web to DB 5432, `DB_REACHABLE_FROM_WEB` came out. | nginx is the service facing the internet. If it gets hacked, the attacker can go straight to the DB without going through app. | `frontend` (web, app) and `backend` with `internal: true` (app, database). web is only on frontend and database is only on backend. | P1 |
| 5.11, 5.12 | Limit memory and CPU | All three services had `mem=0 cpus=0`. Taking 400MB in app worked. | One container (for example a DoS or memory leak) can use all the memory and kill the other services too. | app has `mem_limit: 256m`, `memswap_limit: 256m`, `cpus: 0.5` (web 128m / 0.5, db 512m / 1.0). | P2 |
| 5.29 | Use the PIDs limit | `pids=<nil>`. When I made 500 threads in app, `made 500 threads - no limit hit` came out. | A fork bomb can make processes forever and stop the whole Docker host. | `pids_limit: 100` (web, app), `200` (db). | P2 |
| 5.13 | Read only root filesystem | All three services had `readonly=false`. Inside, app could make `/app/written-by-container` and web could make `/etc/nginx/conf.d/written-by-container`, and both files showed up in my Mac folders. | The attacker can change the app source code or the nginx config in the host folder and keep staying. | `read_only: true` for web and app, `./app:/app:ro`, `:ro` for the nginx config and web page folders, and `tmpfs: [/var/cache/nginx, /run]` for web. | P2 |
| 5.9 | Open only needed ports | app had `8000:8000` and database had `5432:5432`. From my Mac both 5432 and 8000 connected. | The DB is open to the network with a password that is easy to find. With 8000, people can skip nginx and go straight to app. | Deleted `ports:` from app and database. Only web keeps `80:80` and `443:443`. | P1 |
| Image pinning (CIS / NIST supply chain) | Pin image versions | `image: nginx`, `image: postgres`, `image: myapp:latest`. `postgres` pulled 19 and the DB did not start. | The image can change any time without anyone knowing, so the stack can break or a bad upstream image can come in. | `nginx:1.31.10`, `postgres:17`, `myapp:1.0`. I also deleted the useless `version: "3.8"` line. | P2 |

### Things that broke while fixing (and how I fixed them)
- **cap_drop ALL on nginx**: web kept restarting with `chown(...) failed`. When I added CHOWN, `setgid(101) failed` came out, and when I added SETGID, `setuid(101) failed` came out. With CHOWN, SETGID and SETUID it gave 200. NET_BIND_SERVICE was not needed for port 80.
- **cap_drop ALL on postgres**: the first start worked with the same 3. But when I restarted without deleting the volume, it kept restarting with `find: '/var/lib/postgresql/data': Permission denied`. The data folder is 700 and owned by postgres, so root without capabilities cannot look inside. When I added DAC_READ_SEARCH it was fixed. I still see `chmod ... Operation not permitted` warnings, but the DB says `ready to accept connections`, so I did not add FOWNER.
- **Secrets**: at first I put the bottom secrets block inside app, so it failed with `services.app.secrets must be a list`. I also wrote `POSTGRES_PASSWORD_File` instead of `_FILE`.
- **Secrets still in env**: even after fixing compose, `API_KEY` and `DB_PASSWORD` were still shown in app's `env`. The app image was built with the original Dockerfile, so they were baked in with `ENV`. So fixing only compose is not enough. When I changed it to my Part 1 Dockerfile, env only showed the `_FILE` paths and app ran as `uid=10001(jae)`. Inside the container the secret files are `-rw------- jae jae`, so only the app user can read them (this is how Docker Desktop on Mac shows them).
- **Network**: at first even app could not reach the DB. When I checked, I deleted the `networks:` lines by mistake while adding DAC_READ_SEARCH, so database was on `compose-hardened_default`. After putting them back, web gave `DB_BLOCKED_FROM_WEB` and app gave `APP_CAN_REACH_DB`.
- **Memory**: even after `mem_limit: 256m`, 400MB worked. `docker inspect` showed `memswap=536870912`. Docker gives the same size of swap by default, so the real limit was 512MB (600MB gave exit 137). After `memswap_limit: 256m`, 400MB gave exit 137 and 100MB still worked.
- **PIDs**: after `pids_limit: 100`, it stopped at `98 -> can't start new thread` and the site still gave 200.
- **Read only**: nginx failed with `mkdir() "/var/cache/nginx/client_temp" failed (30: Read-only file system)`. I added tmpfs but made a typo `ngnix`, and Docker made that folder without any error, so the same error came out again. After fixing the typo it failed on `/run/nginx.pid`, and when I added `/run` it worked.
- **Ports**: after moving database to the internal network, 5432 was already closed even though `5432:5432` was still in the file. Docker just ignored it without any warning. I deleted it anyway so the file matches what is really happening.
- **Image name**: I wrote `myapp.1.0` instead of `myapp:1.0`, so `docker images` showed `myapp.1.0:latest`. So it was still latest.

### Final check
At 15:02 I deleted everything with `docker compose down -v`, started it from zero with the fixed file, and did all the checks again.

| Check | Original | Fixed |
|---|---|---|
| app privileged | true | false |
| capdrop / no-new-privileges | none | ALL / true on all three |
| app user / CapEff | root / 000001ffffffffff | uid=10001(jae) / 0000000000000000 |
| mount in app | MOUNT_OK | MOUNT_BLOCKED |
| secrets in app env | DB_PASSWORD, API_KEY, SECRET_KEY values | only `_FILE` paths, DEBUG=false |
| web to database | DB_REACHABLE_FROM_WEB | DB_BLOCKED_FROM_WEB |
| ports on my Mac (5432 / 8000) | open / open | closed / closed |
| memory / cpus / pids | 0 / 0 / none | 128m-512m (no swap) / 0.5-1 / 100-200 |
| read only root fs (web / app) | false / false | true / true |
| website | 200 | 200 |
| database restart | - | Up |

The database is still not read only. It needs to write to the data folder and a few other folders, so I left it this time.

The full fixed file is `homework/assets/cyber-hw-14-docker-compose.hardened.yml`.

## Part 3

One thing about my setup first. In Part 2 I ran `stat -fc %T /sys/fs/cgroup` inside the app container and it gave `cgroup2fs`, so my Docker Desktop is on cgroup v2. This escape is a cgroup **v1** thing, so the `release_agent` file it needs is not really there on my machine. So in a way my machine is already safe from this one. But a lot of servers still run v1, so I looked at it anyway. The mount and capability stuff I saw in Part 2 is exactly what this escape needs.

### How it works

cgroups are a Linux kernel thing that groups processes to limit their resources. In cgroup v1 there are two parts that this escape uses:
- `notify_on_release`: a flag. If it is 1 and the last process in that cgroup exits, the kernel runs a "release agent".
- `release_agent`: a file that holds the path of the program the kernel runs at that moment.

The key point is the kernel runs that program **on the host as root**, not inside the container. So if the attacker inside the container can make `release_agent` point to their own script and then make a process exit, the kernel runs their script as root on the host. That is the escape.

The steps are basically:
1. Inside the container, mount a cgroup v1 controller. Mounting needs `CAP_SYS_ADMIN`.
2. Turn on `notify_on_release` and write a host-visible path into `release_agent`. The container files live under the host overlay filesystem, so a path inside the container maps to a real path on the host.
3. Put a small script at that path. This is whatever they want to run as root on the host.
4. Make the last process in the cgroup exit. The kernel sees `notify_on_release=1`, reads `release_agent`, and runs the script as root on the host.

So they get root on the host, which is a full escape.

I did not run this. But in Part 2 I saw the main thing it needs. When app had `privileged: true`, `CapEff` was `000001ffffffffff` (all capabilities, which includes `CAP_SYS_ADMIN`) and `mount` gave `MOUNT_OK`. Mounting is step 1, so a privileged container passes the first step by itself.

### Preconditions

For this to work, all of these have to be true:
- `CAP_SYS_ADMIN` in the container. This is what lets you mount a cgroup filesystem. `privileged: true` gives it (I saw the full CapEff and a mount that worked).
- Mounting is not blocked by seccomp or AppArmor. With privileged, Docker also put `label=disable` (I saw this in Part 2), so the SELinux label is off too.
- cgroup v1 is there, because `release_agent` is a v1 thing. My machine is v2, so this one is not true for me.
- Usually running as root inside the container, so you can mount and write the files.
- For the CVE-2022-0492 version, an unpatched kernel. That CVE let a process set `release_agent` even without `CAP_SYS_ADMIN` in some cases because the kernel did not check it right. It got fixed in the kernel.

### Which of my Part 2 controls stop this

| My Part 2 control | Why it stops this |
|---|---|
| Removed `privileged: true` and `cap_drop: ALL` | This is the main one. Without `CAP_SYS_ADMIN` you cannot mount a cgroup controller, so step 1 fails and the escape never starts. After I removed privileged and dropped all capabilities, `CapEff` was `0000000000000000` and `mount` gave `permission denied`. app gets no capability back. |
| `no-new-privileges:true` | Even if there is a setuid binary in the image, you cannot use it to get `CAP_SYS_ADMIN` back. The process stays at the capabilities it started with (none for app). |
| Non-root user (`USER jae`, uid 10001) | app runs as `uid=10001(jae)`, not root. A normal user cannot mount anyway. This came from my Part 1 Dockerfile. |
| `read_only: true` | The escape has to drop a script somewhere. With a read-only root there are fewer places to write. This is not a full block by itself (they could still write to a volume or tmpfs), so I count it as extra, not the main thing. |

So the capability controls (`cap_drop: ALL` / no privileged) are what really stop it. Read-only and non-root just make it harder.

### Detection

On the host, two things would show someone tried this:
- A `mount` syscall from inside a container mounting a cgroup filesystem. A normal app container almost never mounts anything while running, so a mount is suspicious.
- A write to a `release_agent` file, or `notify_on_release` getting set to 1.

An auditd rule that catches the key syscall (mount):

```
-a always,exit -F arch=b64 -S mount -F auid>=1000 -F auid!=4294967295 -k container_mount
```

This logs every `mount` syscall by a normal user (auid>=1000, not the unset value 4294967295) with the tag `container_mount`, and `ausearch -k container_mount` shows them. I would also watch the file itself:

```
-w /sys/fs/cgroup/*/release_agent -p w -k release_agent_write
```

This logs writes to any `release_agent` file. In a normal stack neither of these should ever fire, so if they do, I would look right away.

### Residual risk

If I apply all my Part 2 controls, is this escape fully stopped? For this exact technique, yes. Without `CAP_SYS_ADMIN` the mount in step 1 cannot happen, and I checked that `mount` gives `permission denied` after my fixes. So this path is closed.

But "this one escape is blocked" is not the same as "you cannot escape the container". What is left:
- A kernel 0-day could give a new way that does not need `CAP_SYS_ADMIN`. CVE-2022-0492 was exactly that - it worked without the capability because of a kernel bug. The only fix for that kind is keeping the host kernel patched.
- If someone later adds a capability back (like `cap_add: SYS_ADMIN` to make something work), the door opens again.
- The database still runs as root inside its container and is not read-only, so it is a weaker spot than app.

Extra things for the residual risk: keep the host kernel updated, keep the default seccomp profile on (it blocks a lot of dangerous syscalls), and turn on user namespace remapping so root inside the container is not root on the host. Those sit on top of the capability controls.