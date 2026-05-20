from keys import generate_keys
from certificates import create_certificate
from encryption import encrypt_message, decrypt_message, decrypt
from cryptography.hazmat.primitives.serialization import load_pem_private_key
from group_manager import create_group, add_user, remove_user, get_user_groups
import json
import base64

def register(username):
    # Ask for a password and generate the user's RSA key pair and X.509 certificate
    password = input("Choose a password: ")
    private_key, public_key = generate_keys(username, password)
    create_certificate(username, private_key, public_key)
    print(f"User {username} registered successfully.")

def send_message(sender, message, password, group_name):
    # Verify the password is correct before allowing the message to be sent
    try:
        with open(f"users/{sender}/{sender}_private.pem", "rb") as f:
            load_pem_private_key(f.read(), password=password.encode())
    except ValueError:
        print("Wrong password! Please try again.")
        return

    # Load the user's group JSON and decrypt the Group Key using their private key
    with open(f"users/{sender}/{sender}_{group_name}.json", "r") as f:
        data = json.load(f)
        ciphertext = base64.b64decode(data["ciphertext"])

    with open(f"users/{sender}/{sender}_private.pem", "rb") as f:
        private_key = load_pem_private_key(f.read(), password=password.encode())
    group_key = decrypt(ciphertext, private_key)

    # Encrypt the message with AES-256-GCM using the Group Key
    ciphertext_msg, nonce = encrypt_message(message, group_key, sender)
    ciphertext_b64 = base64.b64encode(ciphertext_msg).decode()
    nonce_b64 = base64.b64encode(nonce).decode()

    # Load existing messages or start a fresh list if wall.json doesn't exist yet
    try:
        with open("wall.json", "r") as f:
            messages = json.load(f)
    except FileNotFoundError:
        messages = []

    # Append the encrypted message with the group tag so it can be filtered on read
    messages.append({
        "sender": sender,
        "group": group_name,
        "ciphertext": ciphertext_b64,
        "nonce": nonce_b64
    })

    with open("wall.json", "w") as f:
        json.dump(messages, f)
    print("Message sent!")

def read_messages(username, group_name):
    # Load the user's encrypted Group Key from their group JSON
    try:
        with open(f"users/{username}/{username}_{group_name}.json", "r") as f:
            data = json.load(f)
            ciphertext = base64.b64decode(data["ciphertext"])
    except FileNotFoundError:
        print(f"You are not a member of group '{group_name}'.")
        return

    # Verify the password and load the private key to decrypt the Group Key
    password = input("Enter your password: ")
    try:
        with open(f"users/{username}/{username}_private.pem", "rb") as f:
            user_private_key = load_pem_private_key(f.read(), password=password.encode())
    except ValueError:
        print("Wrong password! Please try again.")
        return

    # Decrypt the Group Key using the user's RSA private key
    decrypted_group_key = decrypt(ciphertext, user_private_key)

    # Load wall.json and filter messages that belong to this group
    try:
        with open("wall.json", "r") as f:
            messages = json.load(f)
    except FileNotFoundError:
        print("No messages yet.")
        return

    group_messages = [m for m in messages if m.get("group") == group_name]
    if not group_messages:
        print("No messages in this group yet.")
        return

    # Decrypt and print each message using the Group Key
    print(f"\n=== Messages in '{group_name}' ===")
    for msg in group_messages:
        ciphertext = base64.b64decode(msg["ciphertext"])
        nonce = base64.b64decode(msg["nonce"])
        sender = msg["sender"]
        plaintext = decrypt_message(ciphertext, nonce, decrypted_group_key, sender)
        print(f"{sender}: {plaintext}")

if __name__ == "__main__":
    print("=== Secure Social Media ===")
    while True:
        print("\n1. Register")
        print("2. Create group")
        print("3. Send message")
        print("4. Read messages")
        print("5. Add user to group")
        print("6. Remove user from group")
        print("7. List my groups")
        print("8. Exit")

        choice = input("\nChoose an option: ")

        if choice == "1":
            username = input("Input your username: ")
            register(username)

        elif choice == "2":
            admin = input("Input your username: ")
            admin_password = input("Input your password: ")
            group_name = input("Input group name: ")
            members = input("Enter usernames separated by commas: ").split(",")
            members = [m.strip() for m in members]
            create_group(admin, members, group_name)
            print(f"Group '{group_name}' created!")

        elif choice == "3":
            username = input("Input your username: ")
            password = input("Input your password: ")
            group_name = input("Input group name: ")
            message = input("Input your message: ")
            send_message(username, message, password, group_name)

        elif choice == "4":
            username = input("Input your username: ")
            group_name = input("Input group name: ")
            read_messages(username, group_name)

        elif choice == "5":
            admin = input("Input your username: ")
            admin_password = input("Input your password: ")
            group_name = input("Input group name: ")
            new_user = input("Input new username: ")
            # Load admin's private key to pass to add_user for Group Key decryption
            try:
                with open(f"users/{admin}/{admin}_private.pem", "rb") as f:
                    admin_private_key = load_pem_private_key(f.read(), password=admin_password.encode())
            except ValueError:
                print("Wrong password! Please try again.")
                continue
            result = add_user(admin, admin_private_key, new_user, group_name)
            if result:
                print(result)
            else:
                print(f"{new_user} added to '{group_name}'!")

        elif choice == "6":
            admin = input("Input your username: ")
            admin_password = input("Input your password: ")
            group_name = input("Input group name: ")
            user_to_remove = input("Input username to remove: ")
            # Verify admin password before allowing removal
            try:
                with open(f"users/{admin}/{admin}_private.pem", "rb") as f:
                    load_pem_private_key(f.read(), password=admin_password.encode())
            except ValueError:
                print("Wrong password! Please try again.")
                continue
            remove_user(admin, user_to_remove, group_name)
            print(f"{user_to_remove} removed from '{group_name}'. New group key generated.")

        elif choice == "7":
            username = input("Input your username: ")
            groups = get_user_groups(username)
            if groups:
                print(f"\nGroups for {username}:")
                for g in groups:
                    print(f"  - {g}")
            else:
                print("You are not in any groups yet.")

        elif choice == "8":
            break