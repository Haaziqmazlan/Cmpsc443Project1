# client.py
# This program will act as the client, connecting to the server for file transfers.

import socket
import os
import sys
import srp
import binascii

# --- Configuration ---
HOST = '127.0.0.1'  # The server's hostname or IP address
DOWNLOAD_FOLDER = "client_folder/downloaded" # Folder to save downloaded files
SEND_FOLDER = "client_folder/filestosend" # Folder containing files to send

from util import *
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305


print("--- Client ---")

# Create the download directory if it doesn't exist
if not os.path.exists(DOWNLOAD_FOLDER):
    os.makedirs(DOWNLOAD_FOLDER)
    print(f"Created directory: {DOWNLOAD_FOLDER}")

if not os.path.exists(SEND_FOLDER):
    os.makedirs(SEND_FOLDER)
    print(f"Created directory: {SEND_FOLDER}")


# 1. Create a socket object
with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
    try:
        # 2. Connect to the server
        s.connect((HOST, PORT))
        print(f"Successfully connected to server at {HOST}:{PORT}")

        ''' TODO (Step 1): 
            after connecting, need to derive session keys, and securely exchange them with the server
        '''
        # ---- your code here   ----
        #session_key = b"123" # placeholder for keys to be sent to server
        #s.sendall(session_key) # placeholder for sending keys to server
        # 1) Receive server public key (framed)
        pem_len = int.from_bytes(s.recv(4), "big")
        public_pem = b""
        while len(public_pem) < pem_len:
            chunk = s.recv(pem_len - len(public_pem))
            if not chunk:
                raise ConnectionError("Server closed during key exchange")
            public_pem += chunk

        server_public_key = serialization.load_pem_public_key(public_pem)

        # 2) Generate a fresh random session key for ChaCha20-Poly1305
        session_key = ChaCha20Poly1305.generate_key()

        # 3) Encrypt session key with server's RSA public key (OAEP+SHA256)
        encrypted_session_key = server_public_key.encrypt(
            session_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        # 4) Send framed encrypted session key to server
        s.sendall(len(encrypted_session_key).to_bytes(4, "big"))
        s.sendall(encrypted_session_key)

        # 5) Install for secure_send_msg / secure_receive_msg
        set_session_key(session_key)

        # DO NOT CHANGE THE PRINT STATEMENT BELOW. PRINT SESSION KEY IF SUCCESSFULLY GENERATED.
        print(f"Generated session key {session_key.hex()}") 

        # ---- your code end here  ----

        # --- ID Validation ---
        '''
            TODO (Step 2):
            Client should never send plaintext passwords. 
            Think about the difference between registering a new ID and logging in with an existing ID.
        '''
        user_id = input("Enter your user ID: ")
        password = input("Enter your password: ")
            # Filter your id to only allow a combination of of alphanumeric characters [0-9a-zA-Z], and length to be between 2-20 characters.
        #   Filter your password to only allow alphanumeric characters [0-9a-zA-Z], and its length to be between 8 to 64 characters.
        if not (user_id.isalnum() and 2 <= len(user_id) <= 20):
            print("Invalid user ID format. It should be alphanumeric and 2-20 characters long.")
            sys.exit()
        if not (password.isalnum() and 8 <= len(password) <= 64):
            print("Invalid password format. It should be alphanumeric and 8-64 characters long.")
            sys.exit() 

        mode = input("Are you a new user? (yes/no): ").strip().lower()

        if mode == "yes":
            salt, vkey = srp.create_salted_verification_key(user_id, password)
            salt_hex = binascii.hexlify(salt).decode()
            vkey_hex = binascii.hexlify(vkey).decode()
            msg = f"REGISTER {user_id} {salt_hex} {vkey_hex}"
            print("DEBUG: sending to server:", msg)
            secure_send_msg(s, msg.encode())
            response = secure_receive_msg(s).decode()
            if response != "ID_VALID":
                print("Authentication Failed.")
                sys.exit()
            print("Authentication Successful.")
        else:
            usr =  srp.User(user_id, password)
            uname, A = usr.start_authentication()

            print("DEBUG: sending to server:", f"LOGIN {uname} {A.hex()}")
            secure_send_msg(s, f"LOGIN {uname} {A.hex()}".encode())

            resp = secure_receive_msg(s).decode().split()
            salt_hex, B_hex = resp[0], resp[1] 
            salt = binascii.unhexlify(salt_hex)
            B = binascii.unhexlify(B_hex)

            usr.process_challenge(salt,B)

            M = usr.M
            print("Debug: sending  proof M:", M.hex())
            secure_send_msg(s, M.hex().encode())

            resp = secure_receive_msg(s).decode()
            if resp != "ID_VALID":
                print("Authentication Failed.")
                sys.exit()
            print("Authentication Successful.")     

        """# ---- your code here   ----
        credentials = f"{user_id}{SEPARATOR}{password}" # Placeholder for credentials to be sent 

        # placehoder responce logic for validating credentials
        secure_send_msg(s, credentials.encode('utf-8'))
        
        response = secure_receive_msg(s).decode('utf-8')
        if response != "ID_VALID":

            # DO NOT CHANGE THE PRINT STATEMENT BELOW. ALWAYS INCLUDE IT WHEN ID IS INVALID or REGISTER FAILED.
            print("Authentication Failed.") 
            sys.exit() # Exit the script
        
        # DO NOT CHANGE THE PRINT STATEMENT BELOW. ALWAYS INCLUDE IT WHEN ID IS VALID or REGISTER SUCCESS.
        print("Authentication Successful.")

        # ---- your code end here  ----"""

        

        print("Commands: send <filepath>, get <filename>, exit")

        ''' TODO (Step 3): before you send files, you need to obtain your master key for file encryption
            You should derive the keys from your password. 
            You should use key derivation function PBKDF2
        '''
        # ---- your code here   ----
        file_encryption_key = "" # Placeholder for file encryption key



        # --- Command Loop ---
        while True:
            user_input = input(f"{user_id}> ")
            if not user_input:
                continue

            parts = user_input.split()
            command = parts[0]
            
            secure_send_msg(s, user_input.encode('utf-8')) # Send the full command

            if command == "exit":
                break

            elif command == "send":
                filename = parts[1]
                filepath = os.path.join(SEND_FOLDER, os.path.basename(filename))
                if not os.path.exists(filepath):
                    print(f"Error: File '{filepath}' not found locally.")
                    print("You need to restart the client to send another command after a failed send.")
                    break

                # Wait for server's green light
                server_response = secure_receive_msg(s).decode('utf-8')
                if server_response == "READY_TO_RECEIVE":
                    ''' TODO (Step 3): 
                        before sending it to the server, you should encrypt the file (Secrecy and Integrity)
                    '''
                    with open(filepath, "rb") as f:
                        file_data = f.read()
                        # ---- your code here   ----
                        encrypted_data = encrypt_file_blob(password,file_data) # Placeholder for encrypted file data

                        print(f"Server is ready. Sending file '{filepath}'...")
                         # Send file size first
                        secure_send_msg(s, encrypted_data)  # Placeholder to initiate send_data
                    
                        # Wait for server's final confirmation
                        confirmation = secure_receive_msg(s).decode('utf-8')
                        print(f"Server: {confirmation}")

            elif command == "get":
                filename = parts[1]
                save_path = os.path.join(DOWNLOAD_FOLDER, os.path.basename(filename))
                
                # Check if server has the file
                server_response = secure_receive_msg(s).decode('utf-8')
                if server_response.startswith("ERROR"):
                    print(f"Server: {server_response}")
                elif server_response == "FILE_EXISTS":
                    # Signal server we're ready to receive
                    secure_send_msg(s, "CLIENT_READY".encode('utf-8'))
                    data = secure_receive_msg(s)
                    try:
                        plaintext = decrypt_file_blob(password, data)
                    except Exception as e:
                        print(f"Decryption failed: {e}")
                        plaintext = b""    
                    print(f"received data {plaintext}")
                    with open(save_path, "wb") as f:
                        '''TODO (Step 3): decode the file (Secrecy and Integrity)'''
                        # ---- your code here   ----
                        f.write(plaintext)
                    print(f"File '{filename}' downloaded successfully to '{save_path}'")

    except ConnectionRefusedError:
        print("Connection failed. Is the server running?")
    except Exception as e:
        print(f"An error occurred: {e}")

print("Connection closed.")

