# Smart Attendance Basic

Basic secure-by-default starter for the proposed QR + BLE attendance workflow.

## Included

- FastAPI backend with role-based demo authentication.
- HMAC-signed, short-lived QR tokens.
- Session-bound temporary BLE identifiers.
- Backend-only attendance decisions.
- Database uniqueness constraint preventing duplicate attendance.
- Faculty-generated, student-bound fallback codes.
- Failed-code lockout and faculty confirmation workflow.
- Audit log for key actions.
- Small browser demo and API tests.

## Run

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:ATTENDANCE_SECRET = 'replace-with-a-long-random-production-secret'
uvicorn app:app --reload
```

Open http://127.0.0.1:8000. Swagger API documentation is at http://127.0.0.1:8000/docs.

Demo users are `faculty-1`, `admin-1`, `student-1`, `student-2`, and `student-3`.

## Important BLE boundary

The backend requires a session-bound BLE identifier and challenge evidence, but the browser demo does not advertise or scan real Bluetooth. Native Flutter/Android/iOS code must later implement BLE advertising, scanning, and challenge-response. Client-reported RSSI must not be treated as proof of physical presence.

## Production work remaining

- Replace demo login with institutional SSO/OTP.
- Use a secrets manager and rotate signing keys.
- Add HTTPS, secure cookies or a production token service, CSRF protection where applicable, rate limiting, monitoring, backups, and data-retention controls.
- Implement real native BLE and test across supported Android/iOS devices.
- Add faculty/admin management, class enrollment, correction approval, and privacy policy enforcement.

