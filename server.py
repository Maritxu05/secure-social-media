from flask import Flask, request, jsonify, session, send_from_directory
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from keys import generate_keys
from certificates import create_certificate
from encryption import encrypt_message, decrypt_message, decrypt
from group_manager import create_group, add_user, remove_user, get_user_groups, is_admin
import json, base64, os

app = Flask(__name__, static_folder="templates")
app.secret_key = "your_secret_key_here"

def load_private_key(username, password):
    # Load and decrypt a user's private key from disk using their password
    with open(f"users/{username}/{username}_private.pem", "rb") as f:
        return load_pem_private_key(f.read(), password=password.encode())

def load_wall():
    # Safely load wall.json, returning an empty list if the file is missing or empty
    try:
        with open("wall.json", "r") as f:
            content = f.read().strip()
            return json.loads(content) if content else []
    except FileNotFoundError:
        return []

@app.route("/")
def index():
    return send_from_directory("templates", "index.html")

@app.route("/register", methods=["POST"])
def register():
    # Generate RSA keys and an X.509 certificate for the new user
    data = request.json
    username, password = data["username"], data["password"]
    if os.path.exists(f"users/{username}"):
        return jsonify({"error": "User already exists"}), 400
    private_key, public_key = generate_keys(username, password)
    create_certificate(username, private_key, public_key)
    return jsonify({"success": True})

@app.route("/login", methods=["POST"])
def login():
    # Verify credentials by attempting to load the private key with the given password
    # Store username and password in session for use in subsequent requests
    data = request.json
    username, password = data["username"], data["password"]
    if not os.path.exists(f"users/{username}"):
        return jsonify({"error": "User not found"}), 404
    try:
        load_private_key(username, password)
        session["username"] = username
        session["password"] = password
        return jsonify({"success": True})
    except ValueError:
        return jsonify({"error": "Wrong password"}), 401

@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return jsonify({"success": True})

@app.route("/create_group", methods=["POST"])
def api_create_group():
    # Create a new group with the logged-in user as admin
    data = request.json
    admin = session.get("username")
    members = data["members"]
    group_name = data["group_name"]
    if not admin:
        return jsonify({"error": "Not logged in"}), 401
    result = create_group(admin, members, group_name)
    if result and "ERROR" in str(result):
        return jsonify({"error": result}), 400
    return jsonify({"success": True})

@app.route("/send_message", methods=["POST"])
def api_send_message():
    data = request.json
    sender = session.get("username")
    password = session.get("password")
    message = data["message"]
    group_name = data["group_name"]
    if not sender:
        return jsonify({"error": "Not logged in"}), 401

    # Verify the session password is still valid before encrypting
    try:
        load_private_key(sender, password)
    except ValueError:
        return jsonify({"error": "Authentication failed"}), 401

    group_path = f"users/{sender}/{sender}_{group_name}.json"
    if not os.path.exists(group_path):
        return jsonify({"error": f"You are not in group '{group_name}'"}), 400

    with open(group_path, "r") as f:
        gdata = json.load(f)

    # Decrypt the Group Key using the sender's RSA private key
    ciphertext = base64.b64decode(gdata["ciphertext"])
    private_key = load_private_key(sender, password)
    group_key = decrypt(ciphertext, private_key)

    # Encrypt the message with AES-256-GCM and append it to wall.json
    ciphertext_msg, nonce = encrypt_message(message, group_key, sender)
    entry = {
        "sender": sender,
        "group": group_name,
        "ciphertext": base64.b64encode(ciphertext_msg).decode(),
        "nonce": base64.b64encode(nonce).decode()
    }
    messages = load_wall()
    messages.append(entry)
    with open("wall.json", "w") as f:
        json.dump(messages, f)
    return jsonify({"success": True})

@app.route("/read_messages", methods=["GET"])
def api_read_messages():
    username = session.get("username")
    password = session.get("password")
    group_name = request.args.get("group_name")
    if not username:
        return jsonify({"error": "Not logged in"}), 401
    if not group_name:
        return jsonify({"error": "No group specified"}), 400

    group_path = f"users/{username}/{username}_{group_name}.json"
    if not os.path.exists(group_path):
        return jsonify({"error": f"Not in group '{group_name}'"}), 400

    with open(group_path, "r") as f:
        gdata = json.load(f)

    # Decrypt the Group Key using the user's RSA private key
    try:
        private_key = load_private_key(username, password)
        ciphertext = base64.b64decode(gdata["ciphertext"])
        group_key = decrypt(ciphertext, private_key)
    except Exception:
        return jsonify({"error": "Could not decrypt group key"}), 401

    # Filter wall.json for messages belonging to this group and decrypt each one
    # Messages from other groups or with a wrong key show as encrypted notice
    messages = load_wall()
    result = []
    for msg in messages:
        if msg.get("group") != group_name:
            continue
        try:
            ct = base64.b64decode(msg["ciphertext"])
            nonce = base64.b64decode(msg["nonce"])
            plaintext = decrypt_message(ct, nonce, group_key, msg["sender"])
            result.append({"sender": msg["sender"], "message": plaintext})
        except Exception:
            result.append({"sender": msg["sender"], "message": "[encrypted - not in your group]"})
    return jsonify(result)

@app.route("/add_user", methods=["POST"])
def api_add_user():
    data = request.json
    admin = session.get("username")
    password = session.get("password")
    new_user = data["new_user"]
    group_name = data["group_name"]
    if not admin:
        return jsonify({"error": "Not logged in"}), 401

    # Check admin status before loading private key — non-admins are rejected early
    if not is_admin(admin, group_name):
        return jsonify({"error": "You are not the admin of this group"}), 403

    try:
        private_key = load_private_key(admin, password)
    except ValueError:
        return jsonify({"error": "Wrong password"}), 401

    result = add_user(admin, private_key, new_user, group_name)
    if result and "ERROR" in result:
        return jsonify({"error": result}), 400
    return jsonify({"success": True})

@app.route("/remove_user", methods=["POST"])
def api_remove_user():
    data = request.json
    admin = session.get("username")
    password = session.get("password")
    user_to_remove = data["user_to_remove"]
    group_name = data["group_name"]
    if not admin:
        return jsonify({"error": "Not logged in"}), 401

    # Check admin status before allowing removal — non-admins are rejected early
    if not is_admin(admin, group_name):
        return jsonify({"error": "You are not the admin of this group"}), 403

    try:
        private_key = load_private_key(admin, password)
    except ValueError:
        return jsonify({"error": "Wrong password"}), 401

    # Pass the private key so remove_user can decrypt old messages for re-encryption
    result = remove_user(admin, user_to_remove, group_name, private_key)
    if result and "ERROR" in result:
        return jsonify({"error": result}), 400
    return jsonify({"success": True})

@app.route("/my_groups", methods=["GET"])
def my_groups():
    # Return all groups the logged-in user belongs to
    username = session.get("username")
    if not username:
        return jsonify({"error": "Not logged in"}), 401
    groups = get_user_groups(username)
    return jsonify(groups)

@app.route("/group_members", methods=["GET"])
def group_members():
    # Return the member list and admin for a given group
    username = session.get("username")
    group_name = request.args.get("group_name")
    if not username:
        return jsonify({"error": "Not logged in"}), 401
    if not group_name:
        return jsonify([])
    group_path = f"users/{username}/{username}_{group_name}.json"
    if not os.path.exists(group_path):
        return jsonify([])
    with open(group_path, "r") as f:
        data = json.load(f)
    return jsonify({
        "members": data.get("users", []),
        "admin": data.get("admin", "")
    })

if __name__ == "__main__":
    app.run(debug=True)