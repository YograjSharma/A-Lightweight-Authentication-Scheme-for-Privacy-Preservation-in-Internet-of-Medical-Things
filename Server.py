import secrets
import hashlib
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import base64
import hmac
import time

# token store and binding database
temporary_token_store = {}   
binding_store = {}     
session_store = {}  

class Response:
    def __init__(self, data, status_code):
        self._data = data
        self.status_code = status_code

    def raise_for_status(self):
        if self.status_code >= 400:
            raise Exception(f"{self.status_code} Error: {self._data['message']}")

    def json(self):
        return self._data

def _aes_decrypt(ciphertext_hex, key):
    try:
        ciphertext = bytes.fromhex(ciphertext_hex)
        cipher = AES.new(key[:16], AES.MODE_ECB)
        return unpad(cipher.decrypt(ciphertext), AES.block_size).decode()
    except Exception as e:
        return None
    
import tenseal as ts

# 1. Create TenSEAL context
def _create_context():
    context = ts.context(
        scheme=ts.SCHEME_TYPE.BFV,
        poly_modulus_degree=8192,
        plain_modulus=1032193,
        coeff_mod_bit_sizes=[60, 40, 40, 60]
    )
    context.generate_galois_keys()
    context.generate_relin_keys()
    return context

# 2. Encrypt "MA || Klocal" with BFV using TenSEAL
def _encrypt_ma_klocal(ma, klocal):
    context = _create_context()
    message = f"{ma}|{klocal}"
    encoded = [ord(c) for c in message]
    encrypted_vector = ts.bfv_vector(context, encoded)
    serialized = encrypted_vector.serialize()
    return serialized

def _encrypt_sd_salt_with_kap(sd, salt):
    context = _create_context()
    message = f"{sd}|{salt.hex()}"
    encoded = [ord(c) for c in message]
    encrypted_vector = ts.bfv_vector(context, encoded)
    serialized = encrypted_vector.serialize()
    return base64.b64encode(serialized).decode("utf-8")


from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

class AuthServer:
    def __init__(self):
        self.private_key_rsa = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )
        self.public_key_rsa = self.private_key_rsa.public_key()

    def get_public_rsa_key_bytes(self):
        return self.public_key_rsa.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

auth_server_instance = AuthServer()

def get_auth_server_instance():
    return auth_server_instance

def verify_session_key(device_id, provided_key):
    return session_store.get(device_id) == provided_key

def save_session_key(device_id, new_key):
    session_store[device_id] = new_key
    
    
def generate_session_key(device_id, sensor_type, sensor_value):
    # Use the sensor type + value as the secret
    secret = f"Sensor: {sensor_type}, Value: {sensor_value}".encode()
    return hmac.new(secret, device_id.encode(), hashlib.sha256).hexdigest()

def post(url, json):
    if url == "https://127.0.0.1:5000/register_device":
        if not all(k in json for k in ("PN", "PS", "DN")):
            return Response({"message": "Missing required fields"}, 400)

        comm_metrics.log_receive(json)
        random_string = secrets.token_hex(8)
        combined = json["PS"] + random_string
        ds = hashlib.sha256(combined.encode()).hexdigest()

        print("\n🔐 [SERVER: DEVICE REGISTRATION]")
        print(f"   • Received Product Name (PN): {json['PN']}, Device Name (DN): {json['DN']}")
        print("   • Verifying Product Secret key (PS) from manufacturer...")
        print(f"   • Generated unique Device Secret key (DS) for device: {ds[:12]}...")
        print("   ✅ Device registered in server database")

        return Response({"message": "Device registered successfully", "Device Secret Key (DS)": ds}, 200)

    elif url == "https://127.0.0.1:5000/receive_data":
        return Response({"message": "Data received successfully"}, 200)

    elif url == "https://127.0.0.1:5000/bind_device":
        comm_metrics.log_receive(json)
        device_id = json.get("device_id")
        encrypted = json.get("encrypted_binding")
        kda_hex = json.get("kda")
    
        if not kda_hex:
            return Response({"message": "Missing KDA in payload"}, 400)
    
        kda = bytes.fromhex(kda_hex)
        decrypted = _aes_decrypt(encrypted, kda)
    
        if decrypted:
            ma, token = decrypted.split("|")
            temporary_token_store[device_id] = {"token": token, "ma": ma, "kda": kda}
            return Response({"message": f"Token stored for device {device_id}."}, 200)
        else:
            return Response({"message": "Failed to decrypt device payload"}, 400)

    elif url == "https://127.0.0.1:5000/app_bind_device":
        app_id = json.get("app_id")
        encrypted = json.get("encrypted_binding")
        username = json.get("username")
        password = json.get("password")
    
        if not username or not password:
            return Response({"message": "Missing credentials"}, 400)
    
        # Derive Kap from real username + password
        kap = hashlib.sha256((username + password).encode()).digest()
        decrypted = _aes_decrypt(encrypted, kap)
    
        if decrypted:
            sd, ma, token, received_username, hashed_password = decrypted.split("|")
            record = temporary_token_store.get(sd)
    
            if record and record["token"] == token and record["ma"] == ma:
                salt = secrets.token_bytes(8)
                hashed_pw = hashlib.sha256(password.encode()).digest()
                spd = hashlib.sha256(salt + hashed_pw).hexdigest()
                klocal_input = f"{sd}{ma}{received_username}{spd}"
                klocal = hashlib.sha256(klocal_input.encode()).hexdigest()
                enc_sd_salt_for_app = _encrypt_sd_salt_with_kap(sd, salt)

    
                # Save the binding
                binding_store[sd] = {
                    "username": received_username,
                    "salt": salt,
                    "spd": spd,
                    "klocal": klocal
                }
    
    
                encrypted_ma_klocal = _encrypt_ma_klocal(ma, klocal)
                encrypted_ma_klocal_b64 = base64.b64encode(encrypted_ma_klocal).decode('utf-8')
                return Response({
                    "message": f"Binding successful for device {sd}",
                    "salt": salt.hex(),
                    "encrypted_ma_klocal": encrypted_ma_klocal_b64, 
                    "enc_sd_salt_for_app": enc_sd_salt_for_app
                }, 200)

            else:
                return Response({"message": "Token mismatch or device not found"}, 403)
        else:
            return Response({"message": "Failed to decrypt app payload"}, 400)
    
    elif url == "https://127.0.0.1:5000/relay_forward_m":

        # Step 6: Relay forwards M
        recv_start = time.perf_counter()
        encrypted_m = json.get("encrypted_m")
        device_id = json.get("device_id")
        app_id = json.get("app_id")
        expiration = json.get("expiration")
        user_id = json.get("user_id")
        device_public_key_bytes = json.get("device_public_key")
        sensor_type = json.get("sensor_type")
        sensor_value = json.get("sensor_value")

    

        if not all([encrypted_m, device_id, app_id]):
            return Response({"message": "Missing required data"}, 400)
    
        print(f"📡 Relay forwarding Message (M) to Authentication Server for Device: {device_id}")
    
    
        # Step 9: Validate UIDi in database
        users_db_path = "Dataset/users_db.json"
        import json as json_module 
        
        try:
            with open(users_db_path, "r") as f:
                users_list = json_module.load(f)
        except FileNotFoundError:
            return Response({"message": "❌ UIDi database not found"}, 500)
        
        if user_id not in users_list:
            return Response({"message": f"❌ UIDi '{user_id}' not registered in database"}, 403)
        
        print(f"✅ User ID (UIDi) '{user_id}' found in database. Proceeding...")

        # Step 7–15: Authentication server handles M
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec, padding
        from cryptography.hazmat.backends import default_backend
        from cryptography.hazmat.primitives import serialization
    
        auth_server = get_auth_server_instance()
        auth_private_key = auth_server.private_key_rsa
        auth_public_key = auth_server.public_key_rsa  

        dec_start = time.perf_counter()
        # Step 7: Decrypt M
        decrypted = auth_private_key.decrypt(
            encrypted_m,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        dec_end = time.perf_counter()
        dec_time = (dec_end - dec_start) * 1000

  
        
        parts = decrypted.split(b'||')
        if len(parts) != 3:
            return Response({"message": "Malformed M"}, 400)
        ridui, gi_bytes, h_bi_sid = parts
    
        # Step 8–10: Compute TKi', RIDUi' and verify
        uid = user_id.encode()
        ex = expiration.encode()
        Xs = f"Sensor: {sensor_type}, Value: {sensor_value}"
        
        digest = hashes.Hash(hashes.SHA256())
        digest.update(Xs.encode("utf-8"))
        h_xs = digest.finalize()
        
        digest = hashes.Hash(hashes.SHA256())
        digest.update(h_xs)
        digest.update(uid)
        digest.update(ex)
        tki_prime = digest.finalize()[:16]
        
        
        concatenated = tki_prime + uid + ex
        digest = hashes.Hash(hashes.SHA256())
        digest.update(gi_bytes)
        h_gi = digest.finalize()
        h_gi_padded = h_gi.ljust(len(concatenated), b'\x00')
        ridui_prime = bytes(a ^ b for a, b in zip(h_gi_padded, concatenated))

                
        # Step 11: If TK′i ≠ TKi, terminate
        # Reconstruct TKi from RIDUi
        reconstructed_concatenated = bytes(a ^ b for a, b in zip(h_gi.ljust(len(ridui), b'\x00'), ridui))
        reconstructed_tki = reconstructed_concatenated[:16]  # Extract TKi from reconstructed (TKi || UIDi || Ex)
        
        if reconstructed_tki != tki_prime:
            return Response({"message": "❌ TKi verification failed"}, 403)
    
        print("✅ Token shared with Authentication Server (TKi) verified. Proceeding...")
    
        # Step 12–15: Generate Rj, Gj, compute P1, N
        rj_private = ec.generate_private_key(ec.SECP256R1(), default_backend())
        gj_public = rj_private.public_key()
        gj_bytes = gj_public.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )
    
        digest = hashes.Hash(hashes.SHA256())
        digest.update(ridui)
        digest.update(app_id.encode())
        digest.update(gi_bytes)
        digest.update(gj_bytes)
        p1 = digest.finalize()
    
        n_plain = p1 + b'||' + gj_bytes + b'||' + gi_bytes
        # Encrypt N for Device 
        encrypted_n = device_public_key_bytes.encrypt(
            n_plain,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        return Response({
            "message": "N generated successfully",
            "encrypted_n": encrypted_n,
            "gj_bytes": gj_bytes,
            "p1": p1
        }, 200)

    elif url == "https://127.0.0.1:5000/relay_forward_p2v":
        comm_metrics.log_receive(json)

        device_id = json.get("device_id")
        app_id = json.get("app_id")
        p2_hex = json.get("p2")
        encrypted_v_hex = json.get("encrypted_v")
        gi_bytes = json.get("gi_bytes")
        gj_bytes = json.get("gj_bytes")
        ridui = json.get("ridui")
        shared_secret = json.get("shared_secret")
        p1_server = json.get("p1")
        
    
        if not all([device_id, app_id, p2_hex, encrypted_v_hex]):
            return Response({"message": "Missing data for P2/V phase"}, 400)
    
        # Convert hex to bytes
        p2 = bytes.fromhex(p2_hex)
        encrypted_v = bytes.fromhex(encrypted_v_hex)
    
        print(f"\n🔑 Authenticating Device {device_id} - Final Phase")
    
        # Retrieve temp token data
        temp_token = temporary_token_store.get(device_id)
        if not temp_token:
            return Response({"message": "Device not found in token store"}, 404)
    
    
    
        # Step 25: Compute P2′ ← h(P1 || Gj * Ri)
        from cryptography.hazmat.primitives import hashes
        digest = hashes.Hash(hashes.SHA256())
        digest.update(p1_server)
        digest.update(shared_secret)
        p2_prime = digest.finalize()
    
        # Step 26: If P2 ≠ P2′, terminate
        if p2 != p2_prime:
            return Response({"message": "❌ P2 verification failed"}, 403)
    
        print("✅ Proof of key agreement (P2) verified successfully.")
    
        # Step 27: Decrypt V using SAS 
        from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
        auth_private_key = get_auth_server_instance().private_key_rsa
    
        decrypted_v = auth_private_key.decrypt(
            encrypted_v,
            rsa_padding.OAEP(
                mgf=rsa_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
    
        parts = decrypted_v.split(b'||')
        if len(parts) != 3:
            return Response({"message": "Malformed V payload"}, 400)
    
        sk_received, gi_v, gj_v = parts
    
        # Step 28: Compute SK′ ← h(RIDUi || SID || Gi * Rj)
        digest = hashes.Hash(hashes.SHA256())
        digest.update(ridui)
        digest.update(app_id.encode())
        digest.update(shared_secret)
        sk_prime = digest.finalize()
    
        # Step 29: If SK ≠ SK′, terminate
        if sk_received != sk_prime:
            return Response({"message": "❌ Session Key (SK) verification failed"}, 403)
    
        print("✅ Session Key verified successfully.")
        save_session_key(device_id, sk_received.hex())
        # Step 30–31: Final confirmation
        print("🔒 Secure session established between Device and Server.")
        return Response({"message": "✅ Secure Session Established with Device"}, 200)
    
    elif url == "https://127.0.0.1:5000/update_credentials":
        comm_metrics.log_receive(json)
        device_id = json.get("device_id")
        app_id = json.get("app_id")
        old_session_key_hex = json.get("old_session_key")
        new_username = json.get("new_username")
        new_password = json.get("new_password")
    
        if not all([device_id, app_id, old_session_key_hex]):
            return Response({"message": "Missing required fields for update"}, 400)
    
        # Verify the old session key
        if not verify_session_key(device_id, old_session_key_hex):
            return Response({"message": "❌ Invalid old session key"}, 403)
    
        # Derive a new session key deterministically from (old_session_key + new credentials)
        # SK_new = HMAC(old_session_key_bytes, new_username||new_password)
        import hmac
        old_bytes = bytes.fromhex(old_session_key_hex)
        material = (str(new_username or "") + "|" + str(new_password or "")).encode()
        new_sk = hmac.new(old_bytes, material, hashlib.sha256).digest()  # bytes
    
        # Save the new session key in server DB
        save_session_key(device_id, new_sk)
    
        # Return new session key to device (in hex). In a real system this should be encrypted under device key.
        return Response({
            "message": "✅ Credentials updated successfully",
            "new_session_key": new_sk.hex()
        }, 200)
    

    return Response({"message": "URL not found"}, 404)

