# 🩸 HemoCore — Blood Bank Management System

A full-featured Flask web application for managing blood bank operations.

## Quick Start

```bash
pip install flask werkzeug
python app.py
```

Then open: http://localhost:5000

## Default Admin Login
- **Email:** admin@bloodbank.com
- **Password:** Admin@1234

## Features

### Admin
- Dashboard with real-time stats, inventory chart, recent activity
- Blood inventory management (add/set stock, track expiry)
- Approve/reject donations (auto-updates inventory)
- Fulfill/reject blood requests (auto-deducts inventory)
- Manage appointments (complete/cancel)
- User management (activate/deactivate, promote to admin)
- Reports & analytics (monthly trends, blood type distribution, top donors, expiry alerts, activity log)

### Donors / Users
- Register & login
- Submit blood donation requests
- Request blood for patients (set urgency: normal / urgent / critical)
- Schedule appointments (donation, checkup, consultation, transfusion follow-up)
- View personal donation history and request status
- Edit profile & change password

## Tech Stack
- **Backend:** Python + Flask
- **Database:** SQLite (auto-created as `bloodbank.db`)
- **Frontend:** Tailwind CSS CDN + Chart.js + custom CSS
- **Auth:** Session-based with SHA-256 password hashing
- **Fonts:** Syne (headings) + DM Sans (body)

## File Structure
```
bloodbank/
├── app.py              # Main Flask app + all routes
├── requirements.txt
├── bloodbank.db        # Auto-generated SQLite database
└── templates/
    ├── base.html           # Shared layout + sidebar navigation
    ├── login.html          # Split-screen login page
    ├── register.html       # Registration form
    ├── admin_dashboard.html
    ├── user_dashboard.html
    ├── inventory.html      # Blood stock cards + inline edit
    ├── donations.html      # Filterable donations table
    ├── new_donation.html
    ├── requests.html       # Blood requests with urgency sorting
    ├── new_request.html
    ├── appointments.html
    ├── new_appointment.html
    ├── users.html          # Searchable user management
    ├── profile.html
    └── reports.html        # Charts + top donors + activity log
```
