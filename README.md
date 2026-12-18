# Blissful Abodes — Student AWS Implementation

Cloud-hosted hotel reservation application built with **Python 3**, **Flask**, **Gunicorn**, **Amazon EC2**, **Amazon DynamoDB**, **AWS IAM**, and **Amazon SNS**.

## Repository Structure

```text
BlissfulAbodes/
├── templates/
│   ├── base.html
│   ├── index.html
│   ├── login.html
│   ├── register.html
│   ├── guest_dashboard.html
│   ├── dashboard.html
│   └── error.html
├── app.py
├── requirements.txt
├── README.md
├── .gitignore
└── .env.example
```

## AWS Resources Required (`us-east-1`)

1. **DynamoDB Tables** (Provisioned 5 RCU / 5 WCU):
   - `BlissfulAbodes_Users` (Partition key: `email`, String)
   - `BlissfulAbodes_Rooms` (Partition key: `room_id`, String)
   - `BlissfulAbodes_Bookings` (Partition key: `booking_id`, String)
2. **Amazon SNS Topic**:
   - `BlissfulAbodes_Notifications` with a **Confirmed** email subscription.
   - Note: SNS messages intentionally omit private customer emails and passwords.
3. **IAM Role (`BlissfulAbodesEC2Role`)**:
   - Attached policy `BlissfulAbodesAppPolicy` allowing `dynamodb:GetItem`, `dynamodb:PutItem`, `dynamodb:UpdateItem`, `dynamodb:Scan` on the three tables and `sns:Publish` on the SNS topic.
4. **Amazon EC2**:
   - Ubuntu 24.04 LTS (`t2.micro` or `t3.micro`), Security Group allowing TCP `22` and `8000` from your IP, and `BlissfulAbodesEC2Role` attached as the IAM instance profile.

## EC2 Quick Start

```bash
sudo apt update
sudo apt install -y git python3-venv python3-pip
git clone https://github.com/<YOUR_GITHUB_USERNAME>/BlissfulAbodes.git
cd BlissfulAbodes
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Export required environment variables (replace `YOUR_ACCOUNT_ID`):

```bash
export AWS_REGION="us-east-1"
export DYNAMODB_USERS_TABLE="BlissfulAbodes_Users"
export DYNAMODB_ROOMS_TABLE="BlissfulAbodes_Rooms"
export DYNAMODB_BOOKINGS_TABLE="BlissfulAbodes_Bookings"
export SNS_TOPIC_ARN="arn:aws:sns:us-east-1:YOUR_ACCOUNT_ID:BlissfulAbodes_Notifications"
export FLASK_SECRET_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
```

Create the initial Administrator user in DynamoDB and start Gunicorn on port `8000`:

```bash
python3 app.py --create-admin
gunicorn --workers 2 --bind 0.0.0.0:8000 app:app
```

Visit `http://<EC2_PUBLIC_IP>:8000` (HTTP, not HTTPS). On first load, Rooms `101`–`302` are automatically seeded into `BlissfulAbodes_Rooms`.

## Key Features & Verification

- **Guests**: Register (duplicate emails blocked by `attribute_not_exists(email)`), browse rooms, reserve non-overlapping dates (overlaps blocked with `"Room <num> is already reserved..."`), cancel bookings, receive SNS confirmation alerts.
- **Staff**: Check guests in/out, update live room statuses (`/staff/rooms/<room_id>/status`), add new rooms (e.g., Room `401` Suite), send manual test SNS alerts.
- **Administrators**: Manage user roles (`guest`, `staff`, `admin`), view occupancy rate & revenue analytics, inspect recent `boto3` query latencies and active Flask session structure.
- **RBAC Security**: Unauthorized Guest POST requests to `/staff/rooms/101/status` return HTTP `403`.
