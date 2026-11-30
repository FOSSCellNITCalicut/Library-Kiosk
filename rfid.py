import socket
import time
import json
import qrcode

# Configuration
READER_IP = '192.168.240.132'
READER_PORT = 100
TIMEOUT_SECONDS = 3.0  
OUTPUT_FILE = 'active_books.json'

# The raw byte command you discovered for reading tags
READ_TAG_CMD = bytearray([10, 255, 3, 65, 16, 163])

def generate_terminal_qr(payload_dict):
    data_str = json.dumps(payload_dict)
    qr = qrcode.QRCode(border=2) 
    qr.add_data(data_str)
    qr.make(fit=True)
    
    print(f"\n--- Active Books: {len(payload_dict['books'])} | Window ID: {payload_dict['time_window']} ---")
    print("regenerating timed qr...")
    
    matrix = qr.get_matrix()
    for row in matrix:
        line = "".join("  " if pixel else "██" for pixel in row)
        print(line)
        
    print("-" * 40 + "\n")

def start_command_tracker():
    while True:
        print(f"\n[NETWORK] Connecting to RFID Reader at {READER_IP}:{READER_PORT}...")
        
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
                s.settimeout(1.0) 
                s.connect((READER_IP, READER_PORT))
                print("[NETWORK] Connected! Sending command frames to poll tags...\n")
                
                last_seen_tags = {}  
                last_reported_payload = {} 
                
                while True:
                    try:
                        # 1. Actively send the read command to the reader
                        s.sendall(READ_TAG_CMD)
                        
                        # 2. Receive the response data from the reader
                        data = s.recv(1024)
                        if not data:
                            print("\n[NETWORK] Connection closed by reader. Reconnecting...")
                            break 
                            
                        # 3. Parse the incoming response bytes
                        # Depending on the reader's binary response structure, 
                        # you will extract the ASCII/Hex EPC string from the response payload.
                        # For now, let's look at raw conversion or parse based on your previous format:
                        if len(data) > 0:
                            # Convert received response to hex or ascii depending on what the reader replies with
                            # (If it replies in binary response frames, you'll slice the packet here to find the EPC bytes)
                            hex_resp = data.hex().upper()
                            
                            # DEBUG: Print raw response so you can see what the reader replies with to your command
                            print(f"Raw Response: {hex_resp}")
                            
                            # TODO: Once you see the response structure from your command, 
                            # extract the actual EPC string and update its timestamp:
                            # epc = extract_epc_from_response(data)
                            # last_seen_tags[epc] = time.time()

                    except socket.timeout:
                        # If no response or tags found in this cycle, just continue loop
                        pass
                    except (ConnectionResetError, BrokenPipeError, OSError) as e:
                        print(f"\n[NETWORK] Connection lost ({e}). Reconnecting...")
                        break 
                            
                    # --- Reliable State & Timestamp Evaluation ---
                    current_time = time.time()
                    current_active_set = set()
                    
                    for epc, timestamp in list(last_seen_tags.items()):
                        if (current_time - timestamp) > TIMEOUT_SECONDS:
                            del last_seen_tags[epc]
                        else:
                            current_active_set.add(epc)
                    
                    time_window = int(current_time // 5)
                    current_payload = {
                        "time_window": time_window,
                        "timestamp": int(current_time),
                        "books": sorted(list(current_active_set))
                    }
                    
                    if current_payload != last_reported_payload:
                        last_reported_payload = current_payload.copy()
                        with open(OUTPUT_FILE, 'w') as f:
                            json.dump(current_payload, f)
                        generate_terminal_qr(current_payload)
                    
                    # Control polling frequency (e.g., poll every 200ms)
                    time.sleep(0.2)
                        
        except (ConnectionRefusedError, OSError, socket.timeout) as e:
            print(f"[NETWORK] Connection failed: {e}. Retrying in 3 seconds...")
            time.sleep(3)

if __name__ == "__main__":
    try:
        start_command_tracker()
    except KeyboardInterrupt:
        print("\nTracker stopped.")
