from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from encryption import encrypt, decrypt, encrypt_message, decrypt_message
from certificates import verify_certificate
from cryptography.hazmat.primitives.serialization import load_pem_public_key
import json
import base64
import os

def create_group(admin, users, group_name):
    # Work on a clean copy so we never mutate the caller's list
    all_users = list(users)

    # Admin is always first and always in the group
    if admin not in all_users:
        all_users.insert(0, admin)

    # Check all users exist before doing anything
    for user in all_users:
        if not os.path.exists(f"users/{user}"):
            print(f"User {user} does not exist. Please register them first.")
            return f"ERROR - User {user} does not exist"

    group_key = AESGCM.generate_key(bit_length=256)

    # Give every member their own RSA-encrypted copy of the group key
    for user in all_users:
        with open(f"users/{user}/{user}_public.pem", "rb") as f:
            user_public_key = load_pem_public_key(f.read())

        user_ciphertext = encrypt(group_key, user_public_key)
        user_ciphertext_b64 = base64.b64encode(user_ciphertext).decode()

        with open(f"users/{user}/{user}_{group_name}.json", "w") as f:
            json.dump({
                "ciphertext": user_ciphertext_b64,
                "users": all_users,
                "admin": admin,
                "group_name": group_name
            }, f)

def add_user(requesting_user, admin_private_key, new_username, group_name):
    with open(f"users/{requesting_user}/{requesting_user}_{group_name}.json", "r") as f:
        data = json.load(f)

    # Only the admin can add users
    if data.get("admin") != requesting_user:
        return "ERROR - Only the group admin can add users"

    if new_username in data["users"]:
        return f"ERROR - {new_username} is already in this group"

    if not os.path.exists(f"users/{new_username}"):
        return f"ERROR - User {new_username} does not exist"

    if not verify_certificate(new_username):
        return "ERROR - Username certificate invalid"

    # Decrypt the group key using the admin's private key
    ciphertext = base64.b64decode(data["ciphertext"])
    decrypted_group_key = decrypt(ciphertext, admin_private_key)

    # Encrypt the group key for the new user
    with open(f"users/{new_username}/{new_username}_public.pem", "rb") as f:
        user_public_key = load_pem_public_key(f.read())
    new_ciphertext = encrypt(decrypted_group_key, user_public_key)
    new_ciphertext_b64 = base64.b64encode(new_ciphertext).decode()

    # Build updated members list
    updated_users = data["users"] + [new_username]
    admin = data["admin"]

    # Update every existing member's JSON with the new members list
    for user in data["users"]:
        user_path = f"users/{user}/{user}_{group_name}.json"
        with open(user_path, "r") as f:
            user_data = json.load(f)
        user_data["users"] = updated_users
        with open(user_path, "w") as f:
            json.dump(user_data, f)

    # Create the new user's own group JSON
    with open(f"users/{new_username}/{new_username}_{group_name}.json", "w") as f:
        json.dump({
            "ciphertext": new_ciphertext_b64,
            "users": updated_users,
            "admin": admin,
            "group_name": group_name
        }, f)

def remove_user(requesting_user, user_to_remove, group_name, admin_private_key):
    # Load admin's group data
    with open(f"users/{requesting_user}/{requesting_user}_{group_name}.json", "r") as f:
        data = json.load(f)

    # Only the admin can remove users
    if data.get("admin") != requesting_user:
        return "ERROR - Only the group admin can remove users"

    if user_to_remove not in data["users"]:
        return f"ERROR - {user_to_remove} is not in this group"

    if user_to_remove == requesting_user:
        return "ERROR - Admin cannot remove themselves"

    # Snapshot original state before any changes
    original_users = list(data["users"])
    admin = data["admin"]
    updated_users = [u for u in original_users if u != user_to_remove]

    # Decrypt the OLD group key using admin's private key
    # This is needed to re-encrypt existing wall messages
    old_group_key = decrypt(base64.b64decode(data["ciphertext"]), admin_private_key)

    # Generate a brand new group key
    new_group_key = AESGCM.generate_key(bit_length=256)

    # Re-encrypt all existing wall messages for this group with the new key
    # so remaining members can still read message history
    wall_path = "wall.json"
    try:
        with open(wall_path, "r") as f:
            content = f.read().strip()
            all_messages = json.loads(content) if content else []
    except FileNotFoundError:
        all_messages = []

    for msg in all_messages:
        if msg.get("group") != group_name:
            continue
        try:
            # Decrypt with old key
            ct = base64.b64decode(msg["ciphertext"])
            nonce = base64.b64decode(msg["nonce"])
            plaintext = decrypt_message(ct, nonce, old_group_key, msg["sender"])
            # Re-encrypt with new key
            new_ct, new_nonce = encrypt_message(plaintext, new_group_key, msg["sender"])
            msg["ciphertext"] = base64.b64encode(new_ct).decode()
            msg["nonce"] = base64.b64encode(new_nonce).decode()
        except Exception:
            pass  # skip any messages that can't be decrypted

    # Write updated messages back to wall
    with open(wall_path, "w") as f:
        json.dump(all_messages, f)

    # Encrypt new group key for each remaining member
    # Build everything in memory first, then write to avoid partial state on disk
    writes = {}
    for user in updated_users:
        with open(f"users/{user}/{user}_public.pem", "rb") as f:
            public_key = load_pem_public_key(f.read())

        ciphertext = encrypt(new_group_key, public_key)
        ciphertext_b64 = base64.b64encode(ciphertext).decode()

        writes[user] = {
            "ciphertext": ciphertext_b64,
            "users": updated_users,
            "admin": admin,
            "group_name": group_name
        }

    # Only write to disk once everything is prepared successfully
    for user, user_data in writes.items():
        with open(f"users/{user}/{user}_{group_name}.json", "w") as f:
            json.dump(user_data, f)

    # Remove the kicked user's group JSON so they can't see the group anymore
    stale_path = f"users/{user_to_remove}/{user_to_remove}_{group_name}.json"
    if os.path.exists(stale_path):
        os.remove(stale_path)

def get_user_groups(username):
   #Return a list of group names the user belongs to.
    groups = []
    user_dir = f"users/{username}"
    if not os.path.exists(user_dir):
        return groups
    for filename in os.listdir(user_dir):
        if filename.endswith(".json"):
            prefix = f"{username}_"
            if filename.startswith(prefix):
                group_name = filename[len(prefix):-5]
                groups.append(group_name)
    return groups

def is_admin(username, group_name):
    #Check if a user is the admin of a group.
    group_path = f"users/{username}/{username}_{group_name}.json"
    if not os.path.exists(group_path):
        return False
    with open(group_path, "r") as f:
        data = json.load(f)
    return data.get("admin") == username