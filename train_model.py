import pandas as pd
import numpy as np
import os
import joblib
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler, LabelEncoder
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense, LSTM, Dropout
from tensorflow.keras.callbacks import EarlyStopping

# Define the paths
DATASET_PATH = "CIC-IDS-2017-sample.csv" # The user should replace this with their actual dataset
MODEL_OUTPUT_PATH = "brain.keras"
SCALER_OUTPUT_PATH = "scaler.pkl"

def load_and_clean_data(filepath):
    print(f"[*] Loading dataset from {filepath}...")
    try:
        df = pd.read_csv(filepath)
    except FileNotFoundError:
        print(f"[!] Error: File {filepath} not found. Please provide a valid dataset.")
        # Create a mock dataset for demonstration if file not found to allow the code to run
        print("[*] Generating a mock dataset for demonstration purposes...")
        np.random.seed(42)
        # Using 10 features as a placeholder for the 70+ CICFlowMeter features
        mock_data = np.random.rand(1000, 10)
        mock_labels = np.random.choice(['BENIGN', 'DDoS', 'PortScan'], 1000)
        df = pd.DataFrame(mock_data, columns=[f"Feature_{i}" for i in range(10)])
        df['Label'] = mock_labels
        
    print("[*] Cleaning data...")
    # Strip whitespace from column names
    df.columns = df.columns.str.strip()
    
    # Drop rows with NaN or Infinity
    df.replace([np.inf, -np.inf], np.nan, inplace=True)
    df.dropna(inplace=True)
    
    return df

def preprocess_data(df):
    print("[*] Preprocessing features and labels...")
    # Assume 'Label' is the target column
    if 'Label' not in df.columns:
        raise ValueError("Dataset must contain a 'Label' column.")
    
    # Separate features and target
    X = df.drop('Label', axis=1)
    y = df['Label']
    
    # Convert string features to numeric if any (basic handling)
    for col in X.select_dtypes(include=['object']).columns:
        le = LabelEncoder()
        X[col] = le.fit_transform(X[col])
        
    # Encode labels: 0 for BENIGN, 1 for Attack
    y = y.apply(lambda x: 0 if x == 'BENIGN' else 1)
    
    # Scale features
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)
    
    # Save the scaler for the live sniffer
    joblib.dump(scaler, SCALER_OUTPUT_PATH)
    print(f"[*] Scaler saved to {SCALER_OUTPUT_PATH}")
    
    return X_scaled, y, scaler

def build_lstm_model(input_shape):
    print("[*] Building LSTM Model (The Brain)...")
    model = Sequential()
    
    # LSTMs expect 3D input: (samples, time_steps, features)
    model.add(LSTM(64, input_shape=input_shape, return_sequences=True))
    model.add(Dropout(0.2))
    
    model.add(LSTM(32, return_sequences=False))
    model.add(Dropout(0.2))
    
    model.add(Dense(16, activation='relu'))
    # Output layer: 1 node with sigmoid for binary classification (prob of attack)
    model.add(Dense(1, activation='sigmoid'))
    
    model.compile(loss='binary_crossentropy', optimizer='adam', metrics=['accuracy'])
    return model

def main():
    df = load_and_clean_data(DATASET_PATH)
    X, y, scaler = preprocess_data(df)
    
    # Reshape input for LSTM [samples, time steps, features]
    # Here we treat each flow as a sequence of length 1.
    X_reshaped = np.reshape(X, (X.shape[0], 1, X.shape[1]))
    
    X_train, X_test, y_train, y_test = train_test_split(X_reshaped, y, test_size=0.2, random_state=42)
    
    model = build_lstm_model((X_train.shape[1], X_train.shape[2]))
    
    print("[*] Training the model...")
    # Early stopping to prevent overfitting
    early_stop = EarlyStopping(monitor='val_loss', patience=3, restore_best_weights=True)
    
    model.fit(X_train, y_train, 
              epochs=10, 
              batch_size=64, 
              validation_split=0.1, 
              callbacks=[early_stop])
    
    print("[*] Evaluating model on test data...")
    loss, accuracy = model.evaluate(X_test, y_test)
    print(f"[+] Test Accuracy: {accuracy*100:.2f}%")
    
    print(f"[*] Saving model to {MODEL_OUTPUT_PATH}...")
    model.save(MODEL_OUTPUT_PATH)
    print("[+] Training complete. The Brain is ready.")

if __name__ == "__main__":
    main()
