# Spam Email Classifier

A Flask web application that uses a scikit-learn text-classification model to label email messages as **spam** or **inbox**. It includes a browser-based inbox, spam folder, user registration, internal messaging, and optional SMTP/IMAP integration for external email accounts. DynamoDB stores user, connection, and message records.

## Features

- Train and compare Naive Bayes, logistic regression, and random forest classifiers using TF-IDF features.
- Register and log in to the application.
- Send internal messages to other registered users; messages are classified and appear in both users' folders.
- Connect an external mail account to fetch messages over IMAP or send over SMTP through the API.
- Browse messages by classification in the inbox and spam views.

## Requirements

- Python 3.10 or later
- AWS credentials and access to DynamoDB, or a running DynamoDB Local instance
- For training: the optional `spam.csv` dataset (the notebook can create a small demonstration dataset if it is missing)

## Setup

From the repository root, create a virtual environment and install dependencies:

```bash
bash setup.sh
```

The script creates `venv/`, installs `requirements.txt`, creates `data/`, and copies `.env.example` to `.env` if needed. The Python application does **not** load `.env` automatically, so load it into your shell before starting the server:

```bash
source venv/bin/activate
set -a
source .env
set +a
```

Edit `.env` first. The default configuration uses AWS in `us-east-1`; for DynamoDB Local, set `DYNAMODB_ENDPOINT` to your local endpoint, such as `http://localhost:8000`. When using AWS, configure credentials using the standard AWS credential chain (for example, an IAM role or AWS CLI profile).

### Train the classifier

The backend looks for `spam_model.pkl` in the repository root. To generate it, install Jupyter and start the training notebook:

```bash
pip install jupyter
jupyter notebook train_spam_model.ipynb
```

Run the notebook cells in order. To train on the dataset, place a CSV named `spam.csv` in `data/`; the notebook expects `v1` (label: `ham` or `spam`) and `v2` (message) columns. The notebook falls back to a tiny repeated sample dataset when the CSV is missing; that fallback is only for demonstration and is not suitable for real classification.

### Start the application

From the repository root, with the virtual environment active and environment variables loaded:

```bash
python backend/app.py
```

Open [http://localhost:5000](http://localhost:5000). The app attempts to create the `Users`, `Connected_Mails`, and `Emails` DynamoDB tables when run directly. On AWS, the configured identity needs permission to create those tables and indexes; alternatively, create them ahead of time according to [DEPLOYMENT.md](DEPLOYMENT.md). Check [http://localhost:5000/health](http://localhost:5000/health) to see whether the model loaded.

If `spam_model.pkl` is absent, the server still starts but classifies messages as `inbox`. Train the model before relying on spam detection.

## Using the application

1. Register an account and log in.
2. To use internal messaging, compose a message addressed to another registered user's email address.
3. To use an external account, connect it from the mail connection page with the provider's SMTP/IMAP settings and an app-specific password where required. The inbox's **Fetch New Emails** action retrieves recent messages.

The Compose page uses internal messaging. External SMTP sending is available through the `/api/send-mail` endpoint.

## API overview

JSON API endpoints are served under `/api`:

| Method | Endpoint | Purpose |
| --- | --- | --- |
| `POST` | `/api/register` | Register with an email and password |
| `POST` | `/api/login` | Verify login credentials |
| `POST` | `/api/connect-mail` | Save SMTP/IMAP account settings |
| `GET` | `/api/get-connected-mail/<user_id>` | Get a user's connected account details |
| `POST` | `/api/send-internal` | Classify and store a message between registered users |
| `POST` | `/api/send-mail` | Send an external email using SMTP and store it |
| `POST` | `/api/fetch-mails` | Fetch email over IMAP, classify, and store it |
| `GET` | `/api/emails/<user_id>` | List a user's messages; optional `?classification=spam` or `?classification=inbox` |
| `GET` | `/api/email/<email_id>` | Get one stored message |
| `GET` | `/health` | Report server and model status |

## Project layout

```text
backend/app.py                 Flask application, API, and DynamoDB integration
frontend/templates/            HTML pages
frontend/static/               CSS and browser-side JavaScript
train_spam_model.ipynb         Data preparation, training, evaluation, and model export
requirements.txt               Python dependencies
setup.sh                       Local environment setup helper
DEPLOYMENT.md                  AWS EC2 and DynamoDB deployment guide
```

## Deployment

See [DEPLOYMENT.md](DEPLOYMENT.md) for instructions to configure DynamoDB and deploy the app on AWS EC2 with Gunicorn and Nginx.

## Security and production notes

This project is a prototype. Do not expose it to untrusted users or use it to store real email credentials without hardening it first. In particular, connected-mail app passwords are currently stored unencrypted in DynamoDB, API routes do not enforce server-side user authentication/authorization, the development server runs with Flask debug mode enabled, and the default secret key must be replaced. Use provider-approved app passwords and a dedicated test account while evaluating the project.
