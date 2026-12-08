import sqlite3 # to create and insert in database
import os
import uuid # generates unique ids for messages
import datetime
from datetime import timedelta
from getpass import getpass # to hide user's certificate password while they type

from cryptography.hazmat.primitives.ciphers.aead import AESGCM # authenticated encryption
from cryptography.hazmat.primitives import hashes, serialization # hash function
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC # kdf for encrypting DEK
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt # kdf for encrypting password
from cryptography.hazmat.primitives.asymmetric import rsa, padding # rsa for key generation
from cryptography.x509.oid import NameOID 
from cryptography import x509 # certificates
from cryptography.exceptions import InvalidKey

DATABASE = "messages.db"

##################################################################
### Please note that hardcoding the password is not best practice, 
### but for the sample project it is the best and simplest option.
PASSWORD = "V9#mQ7!xR2@pL8$wK5^zN"
##################################################################

# storing certificate information
CA_PRIVATE_KEY = "root_ca_private_key.pem"
CA_CERTIFICATE = "root_ca_certificate.pem"

# creating the database to store data in
def initialize_database():
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            password_salt BLOB NOT NULL,
            dek_salt BLOB NOT NULL,
            auth_key BLOB NOT NULL,
            encrypted_dek BLOB NOT NULL,
            dek_nonce BLOB NOT NULL,
            encrypted_private_key BLOB NOT NULL,
            private_key_nonce BLOB NOT NULL,
            certificate BLOB NOT NULL
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS messages (
            id TEXT PRIMARY KEY,
            user_id INTEGER NOT NULL,
            nonce BLOB NOT NULL,
            ciphertext BLOB NOT NULL,
            signature BLOB NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # connects the two tables by the foreign key
    cursor.execute("PRAGMA foreign_keys = ON")

    connection.commit()
    connection.close()

# root CA -- PKI
def initialize_ca():
    # checking if certificate already exists
    if os.path.exists(CA_PRIVATE_KEY) and \
       os.path.exists(CA_CERTIFICATE):
        
        with open(CA_PRIVATE_KEY, "rb") as f:
            # loads private key
            root_key = serialization.load_pem_private_key(
                f.read(),
                password=PASSWORD.encode()
            )

        with open(CA_CERTIFICATE, "rb") as f:
            # loads certificate
            root_cert = x509.load_pem_x509_certificate(
                f.read()
            )

        return root_key, root_cert

    # use rsa with e = 65537 and n of size 3072 bits
    root_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=3072
    )

    # defining certificate
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "ES"),
        x509.NameAttribute(
            NameOID.ORGANIZATION_NAME, "Secure Messages"
        ),
        x509.NameAttribute(
            NameOID.COMMON_NAME, "Root CA"
        ),
    ])

    root_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(root_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(
            datetime.datetime.now(datetime.timezone.utc)
        )
        .not_valid_after(
            datetime.datetime.now(datetime.timezone.utc)
            + datetime.timedelta(days=365 * 10)
        )
        .add_extension(
            x509.BasicConstraints(
                ca=True,
                path_length=None # no subordinate CAs
            ),
            critical=True,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True, # can sign other certs
                crl_sign=True,
                encipher_only=None,
                decipher_only=None,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(
                root_key.public_key()
            ),
            critical=False,
        )
        .sign(root_key, hashes.SHA256())
    )

    # saving the cert and key to respective files
    with open(CA_PRIVATE_KEY, "wb") as f:
        f.write(
            root_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.BestAvailableEncryption(PASSWORD.encode())
            )
        )

    with open(CA_CERTIFICATE, "wb") as f:
        f.write(
            root_cert.public_bytes(
                serialization.Encoding.PEM
            )
        )
    return root_key, root_cert

# key derivation function
def kdf(password, password_salt, dek_salt):
    # PB KDF: deriving a cryptographic key from a password (DEK)
    dek_kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(), # hash func
        length=32, # 32 byte key
        salt=dek_salt, # unique random salt from user
        iterations=600_000,
    )

    # Scrypt: designed for password storage
    password_kdf = Scrypt( 
        salt=password_salt, # unique random salt 
        length=32, # 32 byte key
        n=2**14,
        r=8,
        p=1,
    )

    wrapping_key = dek_kdf.derive(password.encode()) # used to encrypt the DEK
    authentication_key = password_kdf.derive(password.encode()) # used to authenticate password (verify)

    return authentication_key, wrapping_key

# creates digital signature for user
def user_cert(username, public_key, ca_private_key, ca_cert):
    subject = x509.Name([
        x509.NameAttribute(
            NameOID.COUNTRY_NAME, "ES"
        ),
        x509.NameAttribute(
            NameOID.ORGANIZATION_NAME, "Secure Messages"
        ),
        x509.NameAttribute(
            NameOID.COMMON_NAME, username
        )
    ])

    # defining certificate
    ee_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(public_key)
        .serial_number(x509.random_serial_number())
        .not_valid_before(
            datetime.datetime.now(datetime.timezone.utc)
        )
        .not_valid_after(
            datetime.datetime.now(datetime.timezone.utc) + timedelta(days=365)
        )
        .add_extension(
            x509.BasicConstraints(
                ca=False, # not CA
                path_length=None
            ),
            critical=True
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, # for digital signs
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=None,
                decipher_only=None
            ),
            critical=True
        )
        .add_extension(
            x509.ExtendedKeyUsage([
                x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH
            ]),
            critical=False
        )
        # private root CA key to sign user's cert
        .sign(ca_private_key, hashes.SHA256())
    )

    return ee_cert

# allows new users to register
def register(username, password):
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    try:
        password_salt = os.urandom(16) # creates random salt for password encryption
        dek_salt = os.urandom(16) # creates random salt for message key (DEK) encryption

        # derives keys from password
        auth_key, wrapping_key = kdf(password, password_salt, dek_salt)

        # AES-GCM a version of AES that provides integrity and authentication
        # it has an authentication tag to detect if encrypted data was modified

        aad = b"secure-msgs"
        dek = AESGCM.generate_key(bit_length=256) # DEK is used to encrypt the message
        nonce = os.urandom(12)
        aesgcm = AESGCM(wrapping_key)

        # encrypted dek and authentication tag
        ct = aesgcm.encrypt(nonce, dek, aad)

        # use rsa with e = 65537 and n of size 3072 bits
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=3072
        )

        public_key = private_key.public_key()

        # ask user for certificate password -- getpass makes password invisible when typing
        user_cert_key = getpass("Enter a user CA password: ")

        print(user_cert_key)

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(user_cert_key.encode())
        )

        private_nonce = os.urandom(12)

        # encrypted private key 
        encrypted_private_key = aesgcm.encrypt(
            private_nonce,
            private_pem,
            b"secure-msgs-private-key"
        )

        # get root CA certificate
        ca_private, ca_certificate = initialize_ca()

        certificate = user_cert(
            username,
            public_key,
            ca_private,
            ca_certificate,
        )

        certificate_pem = certificate.public_bytes(
            serialization.Encoding.PEM
        )

        # adding new user info to database
        cursor.execute("""
            INSERT INTO users (
                username,
                password_salt,
                dek_salt,
                auth_key,
                encrypted_dek,
                dek_nonce,
                encrypted_private_key,
                private_key_nonce,
                certificate
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            username,
            password_salt,
            dek_salt,
            auth_key,
            ct,
            nonce,
            encrypted_private_key,
            private_nonce,
            certificate_pem
        ))

        connection.commit()

    # since username is unique it would cause error
    except sqlite3.IntegrityError:
        print("\nUsername already taken.")

    finally:
        connection.close()

# allows existing user to login
def login(username, password):
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    # find the user with the given username from the database
    cursor.execute(
        "SELECT * FROM users WHERE username = ?",
        (username,)
    )

    user = cursor.fetchone()
    connection.close()

    # if username does not exist
    if user is None:
        print("Invalid username or password.")
        return None

    user_id = user[0]
    password_salt = user[2]
    dek_salt = user[3]
    auth_key_db = user[4]

    password_kdf = Scrypt(
        salt=password_salt,
        length=32,
        n=2**14,
        r=8,
        p=1,
    )

    _, wrapping_key = kdf(password, password_salt, dek_salt)

    # verify password
    try:
        password_kdf.verify(password.encode(), auth_key_db)

    except InvalidKey:
        print("Invalid username or password.")
        return None

    # trying to use given password to login
    try:
        aesgcm = AESGCM(wrapping_key)
        aad = b"secure-msgs"
        # decrypt(dek nonce, encrypted dek, aad)
        dek = aesgcm.decrypt(user[6], user[5], aad)

        # decrypt(key nonce, encrypted private key, aad)
        private_pem = aesgcm.decrypt(user[8], user[7], 
            b"secure-msgs-private-key")

        # ask user again for their certificate password -- getpass makes it invisible while user types
        user_cert_key = getpass("Enter your user CA password: ")
        
        private_key = serialization.load_pem_private_key(
            private_pem,
            password=user_cert_key.encode()
        )
        # loads certificate
        certificate = x509.load_pem_x509_certificate(user[9])

        print(f"\nWelcome, {username}!") # user logged in successfully

        return {
            "id": user_id,
            "username": username,
            "dek": dek,
            "private_key": private_key,
            "certificate": certificate
        }

    # decryption failed, so login faisl
    except Exception:
        print("\nUnable to unlock account keys.")
        return None

# add a message to the database
def add_message(session, message):
    msg_id = str(uuid.uuid4()) # generates unique message id

    dek = session['dek']
    plaintext = message.encode() # converts message to bytes
    nonce = os.urandom(12)

    # aad with user id and message id
    aad = (
        f"user:{session['id']}:message:{msg_id}"
    ).encode()

    # encrypts the message -- authenticated encryption
    ciphertext = AESGCM(dek).encrypt(
        nonce,
        plaintext,
        aad
    )

    # digital signature generation
    # RSA-PSS: adds randomness to RSA signs
    signature = session["private_key"].sign(
        plaintext,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    # inserting ciphertext and associated data into database
    cursor.execute("""
        INSERT INTO messages (
            id, user_id, nonce, ciphertext, signature
        )
        VALUES (?, ?, ?, ?, ?)
    """, (
        msg_id,
        session["id"],
        nonce,
        ciphertext,
        signature
    ))

    connection.commit()
    connection.close()

# retrieves user's messages to display
def see_messages(session):
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    # find all messages connected to the user id
    cursor.execute("""
        SELECT id, nonce, ciphertext
        FROM messages
        WHERE user_id = ?
    """, (session["id"],))

    msgs = cursor.fetchall()
    connection.close()

    # if msgs is empty, the user has no messages
    if not msgs:
        print("\nNo messages found.")
        return

    print("\n----- YOUR Messages -----")

    for msg_id, nonce, ciphertext in msgs:
        # using same aad as above to decrypt messages
        aad = (
            f"user:{session['id']}:message:{msg_id}"
        ).encode()

        # try to decrypt messages
        try:
            plaintext = AESGCM(
                session["dek"]
            ).decrypt(
                nonce,
                ciphertext,
                aad
            )

            # prints each message
            print("\nMessage ID:", msg_id)
            print("Content:", plaintext.decode())

        except Exception:
            print("\nERROR: Message authentication failed!")

# checks if user's certificate was issued by root CA
def verify_cert(cert):
    # gets root certificate
    _, ca_cert = initialize_ca()

    # checks if the user's cert issuer matches the root ca
    if cert.issuer != ca_cert.subject:
        return False

    now = datetime.datetime.now(datetime.timezone.utc)

    # checks if certificate is still valid
    if not (cert.not_valid_before_utc <= now <= cert.not_valid_after_utc):
        return False

    # try to verify certificate
    try:
        ca_cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(), # uses RSA PKCS1 v1.5 (default for certificate builder x.509)
            cert.signature_hash_algorithm
        )
        return True
    except Exception:
        return False

# verify the message's digital signature
def verify_message(session, msg_id):
    connection = sqlite3.connect(DATABASE)
    cursor = connection.cursor()

    # finds all messages with the message id and user id
    cursor.execute("""
        SELECT nonce, ciphertext, signature
        FROM messages
        WHERE id = ? AND user_id = ?
    """, (msg_id, session['id']))

    msg = cursor.fetchone()
    connection.close()

    # checks if message exists
    if msg is None:
        print("\nMessage not found.")
        return

    nonce, ciphertext, signature = msg

    # same aad as above
    aad = (
        f"user:{session['id']}:message:{msg_id}"
    ).encode()

    # try to decrypt the plaintext
    try:
        plaintext = AESGCM(
            session['dek']
        ).decrypt(
            nonce,
            ciphertext,
            aad
        )

        cert = session["certificate"]

        # verify cert (if it is not valid print "failed")
        if not verify_cert(cert):
            print("\nCertificate verification FAILED.")
            return

        public_key = cert.public_key()

        # digital signature verification
        public_key.verify(
            signature,
            plaintext,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )

        print("\nDigital signature is VALID.")
        print("Certificate is trusted by Root CA.")

    except Exception:
        print("\nVerification FAILED.")

# main function to communicate with user
def main():
    # initialize database and certificate
    initialize_database()
    initialize_ca()

    print("\n       SECURE MESSAGES APP")

    # options for user
    while True:
        print("\n1. Register")
        print("2. Login")
        print("3. Exit")

        choice = input("\nSelect: ")

        # user wants to register
        if choice == "1":
            username = input("Username: ")
            password = input("Password: ")

            if len(password) < 10:
                print("Password must have at least 10 characters.")
                continue

            register(username, password)

        # user wants to login
        elif choice == "2":
            username = input("Username: ")
            password = input("Password: ")

            session = login(username, password)

            # if login failed
            if session is None:
                continue

            # options for user once logged in
            while True:
                print("\n----- USER MENU -----")
                print("1. Add message")
                print("2. See messages")
                print("3. Verify message signature")
                print("4. Logout")

                option = input("\nSelect: ")

                # user wants to add message
                if option == "1":
                    message = input("Enter message: ")
                    add_message(session, message)

                # user wants to see messages
                elif option == "2":
                    see_messages(session)

                # user wants to verify message
                elif option == "3":
                    msg_id = input("Enter message ID: ")
                    verify_message(session, msg_id)

                # user wants to log out
                elif option == "4":
                    print("\nLogged out.")
                    break

                else:
                    print("Invalid option.")

        # user wants to exit
        elif choice == "3":
            print("\nBye!")
            break

        else:
            print("Invalid selection.")


if __name__ == "__main__":
    main()
