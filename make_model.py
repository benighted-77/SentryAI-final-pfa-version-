import joblib
from sklearn.ensemble import RandomForestClassifier
print("[INFO] Generating advanced training data (4 Features)...")
# Features: [icmp_count, tcp_ports_scanned, tcp_packet_count, udp_packet_count]
X = [
    # --- LABEL 0: NORMAL TRAFFIC (Background noise) ---
    [0, 0, 0, 0], [0, 0, 0, 1], [0, 0, 0, 5],     # Idle / Small DNS requests
    [0, 1, 1, 0], [0, 1, 5, 0], [0, 2, 15, 0],    # Normal web browsing
    [1, 1, 2, 2], [2, 1, 5, 5], [4, 1, 10, 8],    # Occasional pings + background traffic
    [0, 5, 30, 20], [0, 3, 50, 10],               # Active download / streaming
    
    # --- LABEL 1: ATTACKS ---
    # ICMP Flood
    [100, 1, 2, 0], [300, 0, 0, 0], [50, 2, 5, 1],       
    
    # TCP Port Scan (Touching many different ports)
    [0, 50, 50, 0], [2, 80, 85, 2], [0, 100, 100, 0],        
    
    # TCP SYN Flood (High volume to a single/few ports)
    [0, 1, 300, 0], [0, 2, 800, 0], [0, 1, 150, 0],
    
    # UDP Flood
    [0, 0, 5, 300], [1, 1, 0, 600], [0, 0, 0, 150]
]
# Labels: (11 Normal, 11 Attacks)
y = [
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,  # Label 0s
    1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1   # Label 1s
]
print("[INFO] Training Balanced Random Forest Model...")
model = RandomForestClassifier(n_estimators=20, random_state=42)
model.fit(X, y)
print("[INFO] Saving model to rf_model.pkl...")
joblib.dump(model, 'rf_model.pkl')
print("[SUCCESS] Done! The AI is ready.")