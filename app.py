from flask import Flask, render_template, request, redirect, session, flash
import boto3
import os
import hmac
import hashlib
import base64

app = Flask(__name__)
app.secret_key = "PFKsJKcjBNOCV5uVjar3zTTGcvmcIcmDjNJl5h7d"

# AWS Cognito Configuration
AWS_REGION = 'ap-south-1'  # replace with your region
USER_POOL_ID = 'ap-south-1_fzFA557n9'  # replace with your Cognito User Pool ID
CLIENT_ID = '72omuqdj1mlq6nattbfuq0q875'  # replace with your App Client ID
CLIENT_SECRET = '19uhv0161m5q6l6maiaslua57f7n1fu6tfdrf0bjncrs02g37bla'  # replace with your App Client Secret

# Boto3 client
client = boto3.client('cognito-idp', region_name=AWS_REGION)


# Function to generate SECRET_HASH
def get_secret_hash(username):
    message = bytes(username + CLIENT_ID, 'utf-8')
    key = bytes(CLIENT_SECRET, 'utf-8')
    secret_hash = base64.b64encode(
        hmac.new(key, message, digestmod=hashlib.sha256).digest()
    ).decode()
    return secret_hash


@app.route('/')
def index():
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        print("✅ POST request received!")
        email = request.form['email']
        password = request.form['password']

        try:
            response = client.sign_up(
                ClientId=CLIENT_ID,
                SecretHash=get_secret_hash(email),
                Username=email,
                Password=password,
                UserAttributes=[
                    {'Name': 'email', 'Value': email}
                ]
            )
            print("✅ Registered successfully in Cognito!")
            print("📦 Response:", response)
            flash("Registered! Please confirm your email.", "success")
            return redirect('/confirm')
        except client.exceptions.UsernameExistsException:
            flash("User already exists", "danger")
        except Exception as e:
            print("❌ Error:", str(e))
            flash(str(e), "danger")

    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']

        try:
            # Authenticate using Cognito
            response = client.initiate_auth(
                ClientId=CLIENT_ID,
                AuthFlow='USER_PASSWORD_AUTH',
                AuthParameters={
                    'USERNAME': email,
                    'PASSWORD': password,
                    'SECRET_HASH': get_secret_hash(email)
                }
            )

            print("✅ Login success:", response)
            session['email'] = email  # Store email in session

            print("Login successful!", "success")

            # 🔁 Redirect to your main page
            return redirect('/mainpage')  # ← CHANGE this to your actual main route if different

        except client.exceptions.NotAuthorizedException:
            print("❌ Incorrect username or password", "danger")

        except client.exceptions.UserNotConfirmedException:
            print("⚠️ User not confirmed. Please verify your email.", "warning")

        except Exception as e:
            print("❌ Login error:", str(e))
            print(str(e), "danger")

    return render_template('login.html')


@app.route('/confirm', methods=['GET', 'POST'])
def confirm():
    if request.method == 'POST':
        email = request.form['email']
        code = request.form['code']

        try:
            response = client.confirm_sign_up(
                ClientId=CLIENT_ID,
                SecretHash=get_secret_hash(email),
                Username=email,
                ConfirmationCode=code,
            )
            print("✅ Email confirmed! You can now log in.", "success")
            return redirect('/login')
        except client.exceptions.CodeMismatchException:
            print("❌ Incorrect confirmation code.", "danger")
        except client.exceptions.ExpiredCodeException:
            print("❌ Confirmation code expired. Please re-register.", "warning")
        except Exception as e:
            print(str(e), "danger")

    return render_template('confirm.html')

@app.route('/mainpage')
def dashboard():
    if 'email' in session:
        user_email = session['email']
        return render_template('dashboard.html', email=user_email)
    else:
        return redirect('login')


@app.route('/logout')
def logout():
    session.clear()
    print("Logged out!", "info")
    return redirect('/login')

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
