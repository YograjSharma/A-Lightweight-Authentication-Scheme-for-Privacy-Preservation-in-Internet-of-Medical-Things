import time

def forward_to_auth_server(encrypted_m, device_id, app_id, expiration, user_id, device_public_key_bytes, sensor_type, sensor_value):
    from Server import Response

    payload = {
        "encrypted_m": encrypted_m,
        "device_id": device_id,
        "app_id": app_id,
        "expiration": expiration,
        "user_id": user_id, 
        "device_public_key": device_public_key_bytes,
        "sensor_type": sensor_type,
        "sensor_value": sensor_value
    }
    # sending to Auth Server 
    from Server import post
    response = post("https://127.0.0.1:5000/relay_forward_m", json=payload)
 

    # Relay forwards N to Device
    if response.status_code == 200:
        n_data = response.json()
        return Response({
            "message": "✅ N forwarded to device",
            "encrypted_n": n_data["encrypted_n"],
            "gj_bytes": n_data["gj_bytes"],
            "p1": n_data["p1"]
        }, 200)
    else:
        return response
    
    
def send_p2_v_to_auth_server(device_id, app_id, p2, encrypted_v, gi_bytes, gj_bytes, ridui, shared_secret, p1):
    from Server import post

    payload = {
        "device_id": device_id,
        "app_id": app_id,
        "p2": p2.hex(),
        "encrypted_v": encrypted_v.hex(),
        "gi_bytes": gi_bytes,
        "gj_bytes": gj_bytes, 
        "ridui": ridui,
        "shared_secret": shared_secret,
        "p1": p1
    }
    comm_metrics.log_send(payload)

    response = post("https://127.0.0.1:5000/relay_forward_p2v", json=payload)
    return response

def forward_update_credentials(device_id, app_id, old_session_key_hex, new_username, new_password):
    from Server import post
    payload = {
        "device_id": device_id,
        "app_id": app_id,
        "old_session_key": old_session_key_hex,
        "new_username": new_username,
        "new_password": new_password
    }
    comm_metrics.log_send(payload)

    response = post("https://127.0.0.1:5000/update_credentials", json=payload)
    return response
