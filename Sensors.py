import pandas as pd
import numpy as np
import time
import threading
import hashlib
import secrets
from app import Application
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from Server import post
import tenseal as ts
import json
import os
import statistics
from performance_cal import performance_metrics, comm_metrics, Performance

# === Load Dataset ===
file_path = "Dataset/Sensors.csv"
df = pd.read_csv(file_path)

# === Define Sensor Types and Column Mapping ===
sensor_mapping = {
    "Temperature Sensor (°C)": "Temperature (C)",
    "Systolic BP Sensor (mmHg)": "Systolic BP (mmHg)",
    "Diastolic BP Sensor (mmHg)": "Diastolic BP (mmHg)",
    "Respiratory Rate Sensor (breaths/min)": "Respiratory Rate (breaths/min)",
    "Blood Glucose Sensor (mg/dL)": "Blood Glucose (mg/dL)",
    "Pulse Oximeter Sensor (% SpO2)": "Pulse Oximeter (% SpO2)"
}

# Server-side token store
temporary_token_store = {} 


# === Medical Sensor Class ===
class MedicalSensor:
    def __init__(self, sensor_type, data_column, user_instance):
        self.sensor_type = sensor_type
        self.data_column = data_column
        self.random_row = np.random.choice(df.index)
        self.pn = df.loc[self.random_row, "Product Model Name (PN)"]
        self.ps = df.loc[self.random_row, "Product Secret Key (PS)"]
        self.dn = df.loc[self.random_row, "Device Name (DN)"]
        self.sd = f"{self.pn}_{self.dn}"
        self.ds = None
        self.user_instance = user_instance
        self.kda = None
        self.sensor_value = df.loc[self.random_row, self.data_column]
        
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.backends import default_backend
        
        self.private_key_rsa = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
            backend=default_backend()
        )
        self.public_key_rsa = self.private_key_rsa.public_key()
        self.device_public_key = self.public_key_rsa
        self.session_key = None
        
    
    def register_with_auth_server(self):
        print("\n📦 DEVICE REGISTRATION")
        start_time = performance_metrics.start_timer('registration')
        payload = {"PN": self.pn, "PS": self.ps, "DN": self.dn}
        print(f"   • Product Name (PN): {self.pn}")
        print(f"   • Device Name (DN): {self.dn}")
        print("   • Sending Product Secret key (PS) securely to Auth Server...")
        comm_metrics.log_send(payload)
        response = post("https://127.0.0.1:5000/register_device", json=payload)

        response.raise_for_status()
        result = response.json()
        self.ds = result.get("Device Secret Key (DS)")
        
        performance_metrics.count_hash("registration", n=1) 
        performance_metrics.count_aes("registration", n=1) 
        performance_metrics.record_time('registration', start_time)
        print("   • Firmware burning data stored (PN, PS, DN, DS)")
        
    def store_uidi(self, uidi):
        db_path = "Dataset/users_db.json"
        
        if not os.path.exists(db_path):
            with open(db_path, "w") as f:
                json.dump([], f)
    
        with open(db_path, "r") as f:
            users = json.load(f)
    
        if uidi not in users:
            users.append(uidi)
            with open(db_path, "w") as f:
                json.dump(users, f, indent=4)

    def user_for_sensor(self):
        start_time = performance_metrics.start_timer('user_creation')
        user_id, password, temp_key = self.user_instance.create_user()
        self.user_id = user_id
        self.user = (user_id, password)
        self.temp_secure_key = temp_key
        self.store_uidi(self.user_id)
        print("\n👤 USER BINDING STARTED")
        print(f"   • User created: {user_id}")
        print(f"   • Password set: {password}")
        print(f"   • Temporary key generated: {temp_key.hex()[:16]}...")

        encrypted_temp_key = self._encrypt_with_public_key(self.temp_secure_key)
        encrypted_sd = self._encrypt_with_public_key(self.sd)

        ma_id = self.user_instance.app.generate_ma_id()
        self.token = self.user_instance.token()
        self.user_instance.app.app_id = ma_id
        
        print(f"   • Token generated: {self.token[:16]}...")

        original_message = f"MA || Token for {ma_id} and {self.token}"

        encrypted_message = self.user_instance.app.encrypt_ma_id(ma_id, self.token, self.temp_secure_key)

        decrypted_message = self.user_instance.app.decrypt_ma_id(encrypted_message)

        # 🔐 Send binding request
        self.send_binding_request(ma_id, self.token)

        # App sends binding to server
        print("\n📲 [DEVICE → APP → AUTH SERVER: SENDING BINDING REQUEST]")
        
        self.user_instance.app.send_binding_to_auth_server(
            self.sd, ma_id, self.token, user_id, password
        )
        
        # Retrieval of encrypted response from app_bind_device
        response = post("https://127.0.0.1:5000/app_bind_device", json={
            "app_id": ma_id,
            "encrypted_binding": self.user_instance.app._aes_encrypt(
                f"{self.sd}|{ma_id}|{self.token}|{user_id}|{hashlib.sha256(password.encode()).hexdigest()}".encode(),
                hashlib.sha256((user_id + password).encode()).digest()
            ).hex(),
            "username": user_id,
            "password": password
        })
        
        import base64
        
        encrypted_ma_klocal_b64 = response.json().get("encrypted_ma_klocal")
        encrypted_ma_klocal_bytes = base64.b64decode(encrypted_ma_klocal_b64)
        encrypted_vector = ts.bfv_vector_from(self.user_instance.app.context, encrypted_ma_klocal_bytes)
        
        decrypted_values = encrypted_vector.decrypt(secret_key=self.user_instance.app.context.secret_key())
        decrypted_string = ''.join([chr(v) for v in decrypted_values if 0 <= v < 128])


    
    def generate_session_key_kda(self):
        r3 = secrets.token_bytes(8)
        r4 = secrets.token_bytes(8)
        combined = self.ds.encode() + r3 + r4
        return hashlib.sha256(combined).digest()

    def encrypt_binding_payload(self, ma_id, token, kda):
        message = f"{ma_id}|{token}".encode()
        cipher = AES.new(kda[:16], AES.MODE_ECB)
        encrypted = cipher.encrypt(pad(message, AES.block_size))
        return encrypted

    def send_binding_request(self, ma_id, token):
        start_time = performance_metrics.start_timer('binding')
        kda = self.generate_session_key_kda()
        self.kda = kda
        encrypted_payload = self.encrypt_binding_payload(ma_id, token, kda)
    
        payload = {
            "device_id": self.sd,
            "encrypted_binding": encrypted_payload.hex(),
            "kda": kda.hex()  
        }
        comm_metrics.log_send(payload)

        response = post("https://127.0.0.1:5000/bind_device", json=payload)
        response.raise_for_status()
        print(response.json()["message"])

    def _encrypt_with_public_key(self, data):
        if isinstance(data, bytes):
            data = int.from_bytes(data, byteorder='big')
        elif isinstance(data, str):
            if data.isdigit():
                data = int(data)
            else:
                data = int.from_bytes(data.encode('utf-8'), byteorder='big')

        encrypted_data = self.user_instance.app.get_public_key().encrypt(data)
        return encrypted_data

    def store_firmware_data(self):
        return {
            "Product Model Name (PN)": self.pn,
            "Product Secret Key (PS)": self.ps,
            "Device Name (DN)": self.dn,
            "Device Secret Key (DS)": self.ds
        }

    def send_data(self):
        print(f"Sending data for sensor {self.sd} with Device {self.pn}")
        data = {
            "Sensor Type": self.sensor_type,
            "PD": self.pn,
            "DN": self.dn,
            "SD": self.sd,
            "DS": self.ds
        }

        response = post("https://127.0.0.1:5000/receive_data", json=data)
        response.raise_for_status()
        time.sleep(1)

    def local_communication_phase(self, expiration="2025-12-31"):
        start_time = performance_metrics.start_timer('local_comm')
        from cryptography.hazmat.primitives.asymmetric import ec, padding
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.backends import default_backend
    
        print("\n🔐 STARTING LOCAL COMMUNICATION PHASE...\n")
        
        # Step 1: Device Generates Ephemeral Data and RID
        
        # Generate ephemeral ECC key (Ri)
        private_ephemeral = ec.generate_private_key(ec.SECP256R1(), default_backend())
        public_ephemeral = private_ephemeral.public_key()
        g_i_bytes = public_ephemeral.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )
        performance_metrics.count_ecc("local_comm", n=1) # ECC keygen
    
        # Compute deterministic Tki = h(h(Xs) || UIDi || Ex)
        UIDi = self.user_id.encode()
        ex = expiration.encode()
        Xs = f"Sensor: {self.sensor_type}, Value: {self.sensor_value}"
    
        digest = hashes.Hash(hashes.SHA256())
        digest.update(Xs.encode("utf-8"))
        h_xs = digest.finalize()
        performance_metrics.count_hash("local_comm", n=1)

        digest = hashes.Hash(hashes.SHA256())
        digest.update(h_xs)
        digest.update(UIDi)
        digest.update(ex)
        tki = digest.finalize()
        performance_metrics.count_hash("local_comm", n=1)
    
        tki_short = tki[:16]   
    
    
        # Compute h(Gi)
        digest = hashes.Hash(hashes.SHA256())
        digest.update(g_i_bytes)
        h_gi = digest.finalize()
        performance_metrics.count_hash("local_comm", n=1)
    
        # Compose concatenated = (Tki||UIDi||Ex)
        concatenated = tki_short + UIDi + ex
    
        # Compute RID = h(Gi) XOR concatenated (Tki||UIDi||Ex)
        h_gi_padded = h_gi.ljust(len(concatenated), b'\x00')
        rid = bytes(a ^ b for a, b in zip(h_gi_padded, concatenated))
    
        # Random nonce b_i
        b_i = secrets.token_bytes(16)
    
        # Compute h(b_i || AppID)
        digest = hashes.Hash(hashes.SHA256())
        digest.update(b_i)
        digest.update(self.user_instance.app.app_id.encode())
        hb_appid = digest.finalize()
        performance_metrics.count_hash("local_comm", n=1)
        print("📱 Device Side:")
 
        # Step 2: Device Sends Encrypted Message M    
    
        # Encrypt M = Enc_{P_App}(RID, Gi, h(b_i||AppID))
        app_rsa_pubkey = serialization.load_pem_public_key(
            self.user_instance.app.get_public_rsa_key_bytes()
        )
        m_plain = rid + b'||' + g_i_bytes + b'||' + hb_appid
        enc_start = time.perf_counter()
        encrypted_m = app_rsa_pubkey.encrypt(
            m_plain,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        
        print("✅ Encrypted Message (M) and sent to App")
        
        import socket, pickle
        
        payload = {
            "encrypted_m": encrypted_m,
            "public_key": app_rsa_pubkey.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ),
            "rid": rid,
            "user_id": self.user_id,
            "sensor_type": self.sensor_type,
            "sensor_value": self.sensor_value
        }
        
        print("📡 Sending encrypted message to App through LAN...")
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.connect(('127.0.0.1', 6000))  
            latency_start = time.perf_counter()
            send_start = time.perf_counter()
            s.send(pickle.dumps(payload))
            s.shutdown(socket.SHUT_WR) 
            send_end = time.perf_counter()
            send_time = send_end - send_start
            performance_metrics.record_submetric("local_comm", "sending", send_time*1000)
            recv_start = time.perf_counter()
            data = b""
            while True:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
            recv_end = time.perf_counter()
            recv_time = recv_end - recv_start
            performance_metrics.record_submetric("local_comm", "receiving", recv_time*1000)

        
            latency_end = time.perf_counter()
            latency = (latency_end - latency_start) 

        print("📬 [DEVICE] Received response from App.")
        if not data:
            raise Exception("❌ No response received from App over LAN.")
        print("✅ [DEVICE] Response deserialized successfully.")


        

        encrypted_n = response["encrypted_n"]
        g_j_bytes = response["g_j_bytes"]
        p1 = response["p1"]
        self.user_instance.app.p1 = p1
    
        print("\n📱 Device Side:")

        # Step 4: Device Verifies P1, Computes Session Key, Sends V
    
        # Decrypt N = Enc_{P_Device}(P1, Gi, Gj)
        decrypted_n = self.user_instance.app.private_key_rsa.decrypt(
            encrypted_n,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        performance_metrics.count_rsa("local_comm", n=1)
        parts = decrypted_n.split(b'||')
        if len(parts) != 3:
            raise Exception("Malformed N message.")
        p1_received, g_i_bytes_n, g_j_bytes_n = parts
    
        # Recompute P1'
        digest = hashes.Hash(hashes.SHA256())
        digest.update(rid)
        digest.update(self.user_instance.app.app_id.encode())
        digest.update(g_i_bytes)
        digest.update(g_j_bytes)
        p1_prime = digest.finalize()
 
    
        # Verify P1'
        if p1_prime != p1:
            raise Exception("❌ P1 verification failed.")
    
        print("✅ Computed Authentication hash (P1) verified successfully.")
    
        # Compute shared secret Gj * Ri
        shared_secret = private_ephemeral.exchange(
            ec.ECDH(),
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), g_j_bytes)
        )

        
        # Compute P2 = h(P1' || shared_secret)
        digest = hashes.Hash(hashes.SHA256())
        digest.update(p1_prime)
        digest.update(shared_secret)
        p2 = digest.finalize()

    
        # Compute session key SK = h(RID || AppID || shared_secret)
        digest = hashes.Hash(hashes.SHA256())
        digest.update(rid)
        digest.update(self.user_instance.app.app_id.encode())
        digest.update(shared_secret)
        sk = digest.finalize()

    
        # Encrypt V = Enc_{P_App}(SK, Gi, Gj)
        v_plain = sk + b'||' + g_i_bytes + b'||' + g_j_bytes
        encrypted_v = app_rsa_pubkey.encrypt(
            v_plain,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        print("✅ Encrypted Message (V) and sent to App")

        # Send V and P2 to App
        self.user_instance.app.finalize_device_auth(
            encrypted_v,
            p2,
            rid,
            g_i_bytes
        )
    
        performance_metrics.record_time('local_comm', start_time)
        print("\n✅ Local Communication PHASE completed.")
    

    def remote_communication_phase(self, expiration="2025-12-31"):
        start_time = performance_metrics.start_timer('remote_comm')
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.backends import default_backend
    
        print("\n🌐 STARTING REMOTE COMMUNICATION PHASE...\n")
    
        # Step 1: Generate Ri, bi
        self.ri_private = ec.generate_private_key(ec.SECP256R1(), default_backend())
        self.gi_public = self.ri_private.public_key()
        gi_bytes = self.gi_public.public_bytes(
            encoding=serialization.Encoding.X962,
            format=serialization.PublicFormat.UncompressedPoint
        )

        
        # Step 3: Compute TKi = h(h(Xs) || UID || Ex)
        uid = self.user_id.encode()
        ex = expiration.encode()
        Xs = f"Sensor: {self.sensor_type}, Value: {self.sensor_value}"

        
        digest = hashes.Hash(hashes.SHA256())
        digest.update(Xs.encode("utf-8"))
        h_xs = digest.finalize()

        
        digest = hashes.Hash(hashes.SHA256())
        digest.update(h_xs)
        digest.update(uid)
        digest.update(ex)
        tki = digest.finalize()[:16]
      
    
        # Step 3: Compute RIDUi
        digest = hashes.Hash(hashes.SHA256())
        digest.update(gi_bytes)
        h_gi = digest.finalize()

        
        concatenated = tki + uid + ex
        h_gi_padded = h_gi.ljust(len(concatenated), b'\x00')
        ridui = bytes(a ^ b for a, b in zip(h_gi_padded, concatenated))
    
        # Step 4: Compute M
        bi = secrets.token_bytes(16)
        digest = hashes.Hash(hashes.SHA256())
        digest.update(bi)
        digest.update(self.user_instance.app.app_id.encode())
        h_bi_sid = digest.finalize()
 
        
        from Server import get_auth_server_instance
        
        auth_server = get_auth_server_instance()
        auth_public_key = auth_server.get_public_rsa_key_bytes()
        
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding
        
        rsa_public = serialization.load_pem_public_key(auth_public_key)
        enc_start = time.perf_counter()
        encrypted_m = rsa_public.encrypt(
            ridui + b'||' + gi_bytes + b'||' + h_bi_sid,
            rsa_padding.OAEP(
                mgf=rsa_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
 
        
        # Step 5: Send M to Relay Server
        relay_payload = {
            "device_id": self.sd,
            "encrypted_m": encrypted_m,
            "app_id": self.user_instance.app.app_id,
            "expiration": expiration
        }

        print("🔄 Sending Message (M) to Relay Server...")
        
        from Relay_Server import forward_to_auth_server
        latency_start = time.perf_counter()
        # Inside your method:
        response = forward_to_auth_server(
            encrypted_m=encrypted_m,
            device_id=self.sd,
            app_id=self.user_instance.app.app_id,
            expiration=expiration,
            user_id=self.user_id, 
            device_public_key_bytes=self.device_public_key,
            sensor_type=self.sensor_type,
            sensor_value=self.sensor_value
        )
        latency_end = time.perf_counter()
        latency = (latency_end - latency_start)


        
        from cryptography.hazmat.primitives.asymmetric import padding as rsa_padding

        relay_data = response.json()

        encrypted_n = relay_data["encrypted_n"]
        gj_bytes = relay_data["gj_bytes"]
        p1 = relay_data["p1"]

        print("🔓 Decrypting Message (N) from Relay Server...")
        # Step 17: Decrypt N using device's private RSA key
        decrypted_n = self.private_key_rsa.decrypt(
            encrypted_n,
            rsa_padding.OAEP(
                mgf=rsa_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )



        parts = decrypted_n.split(b'||')
        if len(parts) != 3:
            raise Exception("Malformed N from Authentication Server.")
        
        p1_received, gj_bytes_received, gi_bytes_received = parts

        # Step 18: Compute P1' ← h(RIDUi || SID || Gi || Gj)
        digest = hashes.Hash(hashes.SHA256())
        digest.update(ridui)  # same RIDUi we sent
        digest.update(self.user_instance.app.app_id.encode())
        digest.update(gi_bytes)  # original Gi
        digest.update(gj_bytes)  # original Gj
        p1_prime = digest.finalize()
        

        # Step 19: Verify P1
        if p1 != p1_prime:
            raise ValueError("❌ P1 mismatch. Authentication failed.")
        print("✅ Computed Authentication hash (P1) verified by device successfully.")

        # Step 20: Compute P2 ← h(P1 || Gj * Ri)
        gj_public = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), gj_bytes)
        shared_secret = self.ri_private.exchange(ec.ECDH(), gj_public)
        performance_metrics.count_ecc("remote_comm", n=1)
        
        digest = hashes.Hash(hashes.SHA256())
        digest.update(p1_prime)
        digest.update(shared_secret)
        p2 = digest.finalize()

        
        # Step 21: Compute SK ← h(RIDUi || SID || Gi * Rj)
        digest = hashes.Hash(hashes.SHA256())
        digest.update(ridui)
        digest.update(self.user_instance.app.app_id.encode())
        digest.update(shared_secret)
        session_key = digest.finalize()

        print("✅ Session Key computed.")
        self.session_key = session_key
        
        # Step 22: Encrypt V ← EncPLocal(SK || Gi || Gj)
        v_plain = session_key + b'||' + gi_bytes + b'||' + gj_bytes
        encrypted_v = rsa_public.encrypt(
            v_plain,
            rsa_padding.OAEP(
                mgf=rsa_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
 
        
        # Step 23: Send (P2, V) to Relay Server
        print("📤 Sending Proof of key agreement (P2) and Message (V) to Relay Server for Authentication Server...")
        from Relay_Server import send_p2_v_to_auth_server
        relay_response = send_p2_v_to_auth_server(
            device_id=self.sd,
            app_id=self.user_instance.app.app_id,
            p2=p2,
            encrypted_v=encrypted_v, 
            gi_bytes=gi_bytes,
            gj_bytes=gj_bytes,
            ridui=ridui,
            shared_secret=shared_secret,
            p1=p1
        )

        print("✅ Final relay response:", relay_response.json())
        
    def update_credentials_phase(self, new_username=None, new_password=None):
        start_time = performance_metrics.start_timer('credential_update')
        from Relay_Server import forward_update_credentials

        if self.session_key is None:
            print("❗ No session key established — cannot authenticate update request.")
            return
        
        old_sk_hex = self.session_key.hex()
        print("✅ Device sends a Status Update request authenticated with old Session Key(SK).")

 
        # Ask server to update
        response = forward_update_credentials(
            device_id=self.sd,
            app_id=self.user_instance.app.app_id,
            old_session_key_hex=old_sk_hex,
            new_username=new_username,
            new_password=new_password
        )
        
        if response.status_code == 200:
            data = response.json()
            new_sk_hex = data.get("new_session_key")
            print("✅ Server verifies old Session Key (SK) and generates a new session key.")
            if new_sk_hex:
                self.session_key = bytes.fromhex(new_sk_hex)
                print("✅ Device replaces old keys/binding data with new session key.")
            else:
                print("⚠️ Server returned success but no new_session_key")
        else:
            print("❌ Update credentials failed:", response.json())



# === User Class to Handle User Credentials ===
class User:
    _shared_app = None
    _lan_listener_started = False 
    def __init__(self, sensor_id=None):
        self.app = Application()
        self.sensor_id = sensor_id
        if User._shared_app is None:
            User._shared_app = Application()
        self.app = User._shared_app
        self.sensor_id = sensor_id

        if not User._lan_listener_started:
            User._lan_listener_started = True
            self.app.start_lan_listener(host='127.0.0.1', port=6000)
            print("📡 [INFO] LAN listener started (shared across all users).")
            
    def create_user(self):
        return self.app.get_user_credentials()

    def token(self, length=32, as_hex=True):
        return self.app.generate_random_token(length=length, as_hex=as_hex)

# === Initialize and Run Sensors ===
sensors, threads, firmware_burning_data = [], [], []


for i, (sensor_type, column) in enumerate(sensor_mapping.items()):
    
    print(f"\nInitializing sensor: {sensor_type}...") 
    user_instance = User()
    sensor = MedicalSensor(sensor_type, column, user_instance=user_instance)
    # Store Firmware Data
    firmware_burning_data.append(sensor.store_firmware_data())

    sensors.append(sensor)

    # Register Device
    sensor.register_with_auth_server()

    # Create User for Sensor
    sensor.user_for_sensor()

    sensor.local_communication_phase()
    
    sensor.remote_communication_phase()

    # Now update credentials (device asks server to refresh)
    print("\n User changes username/password.")
    sensor.update_credentials_phase(new_username="new_user_1", new_password="NewP@ssw0rd!")
    print("✅ Both Device & Server now use refreshed key for secure communication.\n")
    
# Wait for All Threads to Complete
for t in threads:
    t.join()

# === Save Firmware Burning Data ===
firmware_df = pd.DataFrame(firmware_burning_data)
firmware_path = "Dataset/Firmware_Burning_Data.csv"
firmware_df.to_csv(firmware_path, index=False)

