# Reception Visitor Registration: Linux (AlmaLinux) package

Node.js app + PostgreSQL. Run every command below as root (or with sudo) on the server.

## 1. Copy the folder to the server
From your PC:  scp visitor-app-linux.zip root@SERVER_IP:/root/
On the server: dnf install -y unzip && unzip visitor-app-linux.zip && cd visitor-app-linux

## 2. Install Node.js (version 18 or newer)
node -v        # if this already prints v18 or higher, skip the rest of this step
AlmaLinux 8/9:  dnf module enable -y nodejs:20 && dnf install -y nodejs
AlmaLinux 10:   dnf install -y nodejs   (AlmaLinux 10 has no 'modules', so 'module enable' prints an error; ignore it)

## 3. Install PostgreSQL and create the database
sudo bash deploy/setup-postgres.sh
It asks for a database password and prints a DATABASE_URL line. Copy that line.

## 4. Create the settings file
cp .env.example .env
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"     # copy the output
nano .env
Set: DATABASE_URL (the line from step 3), JWT_SECRET (the long text), ADMIN_PASSWORD, RECEPTION_PASSWORD,
TZ_NAME=Asia/Qatar. Leave PGSSL=false. Save with Ctrl+O, Enter, then Ctrl+X.
The default `receptionist` login is a `user` account with reception permissions.

## 5. Install and start the app
sudo bash deploy/install.sh
The last line should say: Running on http://localhost:3000

## 6. Let the network reach it
sudo bash deploy/nginx.sh
Then open http://SERVER_IP in a browser on another PC and sign in as admin.

## 7. Database backups
- Sign in as an admin, open Administration > Backup, enable automatic daily backups, choose a time, and save. The schedule uses `TZ_NAME` from `.env`; backups are retained for 30 days in `/opt/visitors/backups` by default.
- Copy backups to another machine or storage service too; local backups do not protect against server or disk failure. Set `BACKUP_DIR` in the service environment to use a different writable directory.
- Admins can also download a complete PostgreSQL backup from Administration > Backup. The downloaded `.dump` file is in PostgreSQL custom format and can be restored with `pg_restore`.
- If you previously configured `/etc/cron.d/visitors-backup`, remove or disable that job when switching to the admin schedule to avoid duplicate backups.
- The optional `deploy/backup.sh` script remains available for a system-cron-managed SQL backup; avoid configuring it alongside the admin schedule unless you want both backups.

## Updating later
Unzip the new version, cd into it, and run: sudo bash deploy/install.sh
Your .env and your data are kept.

## Useful commands
systemctl status visitors          journalctl -u visitors -f
systemctl restart visitors         ls /opt/visitors/backups

## Register-only accounts
- In Admin panel > Users, add a `user` account and use Permissions to keep only the registration capabilities you want.
- Accounts with only registration and optional image scanning can use the registration form without dashboard statistics or visitor logs.
- On the first restart after updating, old `receptionist` and `visitor` roles are converted to `user` while preserving their permissions.

## User profiles
- In Admin panel > Users, choose **Edit profile** to set the username/display name, email address, contact number and profile photo. The username/display name must be 3–30 ASCII letters, numbers, dot, dash or underscore; it is lowercased and is also used to sign in. Renaming requires signing in again. Admins can update profiles; users cannot edit their own profile details.
- Profile photos are resized in the browser and stored with the account.

## Registration notifications
- Admin and the default reception account receive registration notifications by default. Admins can also grant the `Receive visitor registration notifications` permission to user accounts.
- New registrations appear in a popup and the notification center. The unread count decreases when a notification is opened or marked read; unread counts are retained for the signed-in user in the current browser session.

## Two-factor authentication
- Admins can enable **Email code** or **Authenticator app** 2FA per account in Administration > Users. Changing an account's 2FA settings signs that account out.
- For authenticator accounts, admins can separately allow **Email fallback** in Users. It requires an account email plus working SMTP and lets users request an email code instead of an authenticator code. Email fallback is less secure than an authenticator app.
- Email codes require a valid email address for the account and working `SMTP_HOST` / sender settings (`SMTP_FROM` or `SMTP_USER`) in `.env`. Codes expire after five minutes and are limited to five attempts.
- If an email 2FA or password-reset code cannot be sent, inspect `journalctl -u visitors -n 50 --no-pager` for the SMTP error. Never share `SMTP_PASS`.
- Authenticator users are prompted to enroll on their next sign-in. They can scan the displayed QR code or add its setup key manually in a TOTP-compatible app, then enter the current six-digit code to finish enrollment. The QR code is generated by the app locally. Admins can reset a lost authenticator by setting that account's 2FA method to Off, then enabling it again.
- Authenticator secrets are encrypted in the database. `TOTP_ENCRYPTION_KEY` can be set to a separate random secret; if omitted, `JWT_SECRET` is used. Keep the chosen key stable and backed up; changing it requires affected users' 2FA settings to be reset.

## Email password recovery
- The sign-in page's **Forgot password?** option sends a one-time code to the registered email address for an active account with password recovery enabled. Admins can enable it per account in Administration > Users > **Save security settings**. Admin accounts default to enabled; regular accounts default to disabled.
- SMTP must be configured and the account must have an email address. The code expires after five minutes and allows up to five attempts. The new password must differ from the current password. Resetting it signs out existing sessions.
- If no code can be issued, a popup asks the user to contact an administrator; it does not distinguish an unknown username from an account without recovery enabled. An admin must enable recovery and add a working email address.

## QID photo capture and OCR
- Use **Scan ID** to select an image, or **Use camera** to capture an ID card with a connected camera.
- In Admin > Users > Permissions, **Scan ID** and **Scan ID cards with camera** are separate permissions. Existing scan permissions are migrated to preserve image-scanning access.
- Browser camera access requires a secure HTTPS address (or localhost). If the app is opened over plain HTTP from another PC, use HTTPS or use **Scan ID** if that permission is enabled.
- OCR runs locally in the browser and the worker is prepared after sign-in for quicker scans. Card images are not uploaded or saved. Fill the frame with the card under even lighting, then review the validated name and 11-digit QID before registering.

## Troubleshooting
- "Cannot find module ...": the packages are missing. Run: cd /opt/visitors && npm install --omit=dev && systemctl restart visitors
- "Could not start" in the log: wrong DATABASE_URL password in /opt/visitors/.env, or step 3 was skipped.
- Login page says "Failed to fetch": the app is not running (systemctl status visitors) or you used the wrong address.
- 502 Bad Gateway: check `journalctl -u visitors -n 50`. If a local module is missing, redeploy from the app folder with `sudo bash deploy/install.sh`; if the app is running, run `setsebool -P httpd_can_network_connect 1`.
- Works on the server but not from other PCs: firewall-cmd --list-services should include http.
- The daily summary email needs internet and SMTP settings in `.env`. Administrators can manage comma-separated report recipients and delivery time in Administration > Daily Reports; `SUMMARY_TO` is used as the initial recipient fallback. Reports include the full visitor list as a PDF attachment. On-screen dates, report date ranges, and exported report dates use `DD/MM/YYYY`; dates remain stored internally in ISO format.

## Branding and company links (new)
- Admin panel > Branding: upload the company logo and set the organisation name. The logo appears on the splash screen,
  the login page, the page header, the Excel and PDF reports and the daily summary email.
- The login page opens with a splash screen (logo, organisation name, short loading bar). Click it to skip.
- Registration form: Company comes first in the second row; once a company is chosen only its own floors and
  departments / people are listed. While adding a department/person in Admin > Departments / People, choose a
  floor for each company; the selected company's department floor is filled automatically on the registration form.
  Use the department's Companies option to set or change each company's floor later, allowing the same department
  to use different floors at different companies. A department name may be reused in another company, but not
  duplicated within the same company. Admin > Companies & Floors > Floors controls available choices.
- On the first start after updating, every company keeps all existing floors and departments, so nothing changes until an admin trims them.
- Check-in times are shown in light green and check-out times in light red. Admins can edit either time from the visitor log; clearing a check-out time marks the visitor as still inside.
- The visitor log can be searched, filtered by date and visit status, and sorted by check-in time.
