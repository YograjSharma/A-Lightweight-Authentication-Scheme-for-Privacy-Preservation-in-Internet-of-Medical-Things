import random
import string
import secrets
import hashlib
from phe import paillier
import tenseal as ts
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from Server import post
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization
from Relay_Server import forward_update_credentials
import time


class Application:
    def __init__(self):
        self.public_key, self.private_key = paillier.generate_paillier_keypair()
        self.context = self.create_context()
        self.sd_store = {}
        self.private_key_rsa = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )
        self.public_key_rsa = self.private_key_rsa.public_key()

        
    def get_public_key(self):
        return self.public_key

    def decrypt_data(self, encrypted_data, as_hex=False):
        decrypted_value = self.private_key.decrypt(encrypted_data)
        if as_hex:
            return hex(decrypted_value)[2:]

        byte_length = (decrypted_value.bit_length() + 7) // 8
        decrypted_bytes = decrypted_value.to_bytes(byte_length, byteorder='big')

        if all(32 <= b <= 126 or b in (9, 10, 13) for b in decrypted_bytes):
            return decrypted_bytes.decode('utf-8')

        return decrypted_value

    def get_user_credentials(self):
        user_id = self._get_user_id()
        password = self._get_password()
        temp_key = self._get_temp_secure_key()
        return user_id, password, temp_key

    def _get_user_id(self, length=8):
        return 'user_' + ''.join(random.choices(string.ascii_lowercase + string.digits, k=length))

    def _get_password(self, length=10):
        chars = string.ascii_letters + string.digits + "!@#$%^&*()"
        return ''.join(random.choices(chars, k=length))

    def _get_temp_secure_key(self):
        return secrets.token_bytes(16)

    def generate_random_token(self, length=32, as_hex=True):
        if as_hex:
            return secrets.token_hex(length // 2)
        return secrets.token_urlsafe(length)

    def generate_ma_id(self):
        random_str = secrets.token_hex(16)
        return hashlib.sha256(random_str.encode()).hexdigest()

    def create_context(self):
        context = ts.context(
            scheme=ts.SCHEME_TYPE.BFV,
            poly_modulus_degree=8192,
            plain_modulus=1032193,
            coeff_mod_bit_sizes=[60, 40, 40, 60]
        )
        context.generate_galois_keys()
        context.generate_relin_keys()
        return context

    def encrypt_ma_id(self, ma_id, token, temp_secure_key):
        key_str = temp_secure_key.hex()
        message = f"{ma_id}|{token}|{key_str}"
        numeric_message = [ord(c) for c in message]
        encrypted_vector = ts.bfv_vector(self.context, numeric_message)
        return encrypted_vector

    def decrypt_ma_id(self, encrypted_vector):
        decrypted_values = encrypted_vector.decrypt(secret_key=self.context.secret_key())
        return ''.join([chr(int(num)) for num in decrypted_values if 32 <= num <= 126])

    def send_binding_to_auth_server(self, sd, ma_id, token, username, password):
        kap = hashlib.sha256((username + password).encode()).digest()
        payload_data = f"{sd}|{ma_id}|{token}|{username}|{hashlib.sha256(password.encode()).hexdigest()}"
        encrypted_payload = self._aes_encrypt(payload_data.encode(), kap)

        print("\n🔐 [APP → AUTH SERVER: BINDING REQUEST]")
  
        
        payload = {
            "app_id": ma_id,
            "encrypted_binding": encrypted_payload.hex(),
            "username": username,
            "password": password
        }
        response = post("https://127.0.0.1:5000/app_bind_device", json=payload)
        response.raise_for_status()
        print("\n🖥️ [SERVER: PROCESSING APP BINDING REQUEST]")
        print("   ✅ User bound to device and Klocal stored")
        print("   ✅ Binding accepted by Auth Server")
        

    def _aes_encrypt(self, plaintext, key):
        cipher = AES.new(key[:16], AES.MODE_ECB)
        return cipher.encrypt(pad(plaintext, AES.block_size))
    
    def store_sd_and_salt(self, sd, salt):
        self.sd_store[sd] = salt 

    def get_salt_for_sd(self, sd):
        return self.sd_store.get(sd)
    
    def get_public_rsa_key_bytes(self):
        return self.public_key_rsa.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

    # STEP 3 – App decrypts M and verifies freshness
    
    
    def start_lan_listener(self, host='127.0.0.1', port=6000):
        import socket, threading, pickle, time, os, json
        from cryptography.hazmat.primitives.asymmetric import ec, padding
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.backends import default_backend
    
        def listen():
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.bind((host, port))
            s.listen(1)
            print(f"📡 [APP] Listening on LAN {host}:{port} ...")
    
            while True:
                conn, addr = s.accept()
                print(f"✅ [APP] Connected to device: {addr}")
    
                data = b""
                while True:
                    chunk = conn.recv(4096)
                    if not chunk:
                        break
                    data += chunk
    
                payload = pickle.loads(data)
                
                # Extract payload values
                encrypted_message = payload["encrypted_m"]
                device_public_key_bytes = payload["public_key"]
                rid_device = payload["rid"]
                UIDi = payload["user_id"]
                sensor_type = payload["sensor_type"]
                sensor_value = payload["sensor_value"]
    
   
                dec_start = time.perf_counter()
                decrypted = self.private_key_rsa.decrypt(
                    encrypted_message,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )

 
    
                parts = decrypted.split(b'||')
                if len(parts) != 3:
                    raise Exception("Malformed M message.")
                rid_received, g_i_bytes, hb_appid = parts
    
                print("\n📲 App Side:")
                print("✅ Message (M) decrypted successfully.")
    
                digest = hashes.Hash(hashes.SHA256())
                digest.update(g_i_bytes)
                h_gi = digest.finalize()
    
                expected_len = 16 + len(UIDi.encode()) + 10
                h_gi_padded = h_gi.ljust(expected_len, b'\x00')
                recomputed_concat = bytes(a ^ b for a, b in zip(h_gi_padded, rid_received))
    
                tki = recomputed_concat[:16]
                UIDi_bytes = recomputed_concat[16:16+len(UIDi)]
                ex = recomputed_concat[16+len(UIDi):]
    
                db_path = "Dataset/users_db.json"
                if not os.path.exists(db_path):
                    raise Exception("❌ UIDi database does not exist.")
    
                with open(db_path, "r") as f:
                    known_uidi_list = json.load(f)
    
                uidi_str = UIDi_bytes.decode() if isinstance(UIDi_bytes, bytes) else UIDi_bytes
                if uidi_str not in known_uidi_list:
                    raise Exception(f"❌ UIDi {uidi_str} not found in registered users.")
                print(f"✅ Unique User ID (UIDi) {uidi_str} found in database.")
    
                Xs = f"Sensor: {sensor_type}, Value: {sensor_value}"
                digest = hashes.Hash(hashes.SHA256())
                digest.update(Xs.encode("utf-8"))
                h_xs = digest.finalize()
    
                digest = hashes.Hash(hashes.SHA256())
                digest.update(h_xs)
                digest.update(UIDi_bytes)
                digest.update(ex)
                tk_prime = digest.finalize()
    
                if tk_prime[:16] != tki:
                    raise Exception("❌ Token freshness verification failed.")
                print("✅ Token freshness verified successfully.")
    
                self.private_ephemeral = ec.generate_private_key(ec.SECP256R1(), default_backend())
                self.public_ephemeral = self.private_ephemeral.public_key()
                g_j_bytes = self.public_ephemeral.public_bytes(
                    encoding=serialization.Encoding.X962,
                    format=serialization.PublicFormat.UncompressedPoint
                )
   
                print("🔑 Generated Random private numbers device (Rj) and app (Gj)")
    
                digest = hashes.Hash(hashes.SHA256())
                digest.update(rid_device)
                digest.update(self.app_id.encode())
                digest.update(g_i_bytes)
                digest.update(g_j_bytes)
                p1 = digest.finalize()
                print(f"📦 Computed Authentication hash (P1): {p1[:8].hex()}... and sent encrypted N to Device")
    
                device_public_key = serialization.load_pem_public_key(device_public_key_bytes)
                n_plain = p1 + b'||' + g_i_bytes + b'||' + g_j_bytes
                encrypted_n = device_public_key.encrypt(
                    n_plain,
                    padding.OAEP(
                        mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(),
                        label=None
                    )
                )
    
                response_data = {
                    "encrypted_n": encrypted_n,
                    "g_j_bytes": g_j_bytes,
                    "p1": p1
                }
    
                # === send response back ===
                print("📤 [APP] Sending response back to Device...")
                conn.send(pickle.dumps(response_data))
                conn.close()
                print("✅ [APP] Response sent successfully.")
    
        # start listener in background thread
        import threading
        thread = threading.Thread(target=listen, daemon=True)
        thread.start()

    # STEP 5 – App verifies P2 and finalizes the Session
    
    def finalize_device_auth(self, encrypted_v, p2, rid, g_i_bytes):
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
    
        # Decrypt V
        decrypted_v = self.private_key_rsa.decrypt(
            encrypted_v,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        
        # Parse V
        parts = decrypted_v.split(b'||')
        if len(parts) != 3:
            raise Exception("Malformed V message.")
        sk, g_i_bytes_v, g_j_bytes_v = parts
        print("\n📲 App Side (Finalization):")
        print("✅ Message (V) decrypted successfully.")
        
        # Recompute the shared secret (G_i * R_j)
        shared_secret = self.private_ephemeral.exchange(
            ec.ECDH(),
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), g_i_bytes)
        )
    
        # Recompute P2'
        digest = hashes.Hash(hashes.SHA256())
        digest.update(self.p1)
        digest.update(shared_secret)
        p2_prime = digest.finalize()
    
        # Verify P2
        if p2 != p2_prime:
            raise Exception("❌ P2 verification failed!")
        print("✅ Proof of key agreement (P2) verified")
        
        # Store the Session Key
        self.session_key = sk
        print("✅ Authentication complete. Session Key (SK) established.")
        
    def request_credentials_update(self, device_id, old_session_key_hex, new_username=None, new_password=None):
        # Calls Relay Server helper which in turn calls Server.post("update_credentials")
    
        
        response = forward_update_credentials(device_id=device_id,
                                              app_id=self.app_id,
                                              old_session_key_hex=old_session_key_hex,
                                              new_username=new_username,
                                              new_password=new_password)
        return response



_shared_app_instance = None

def get_shared_app_instance():
    global _shared_app_instance
    if _shared_app_instance is None:
        _shared_app_instance = Application()
    return _shared_app_instance

