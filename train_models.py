import json
import math
import os
import random
import numpy as np

# Seed for reproducibility
random.seed(42)
np.random.seed(42)

# Paths
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
INTENT_MODEL_PATH = os.path.join(BASE_DIR, "models", "intent_weights.json")
NLP_MODEL_PATH = os.path.join(BASE_DIR, "models", "nlp_weights.json")
VOCAB_PATH = os.path.join(BASE_DIR, "models", "vocab.json")

# Make models directory if not exists
os.makedirs(os.path.join(BASE_DIR, "models"), exist_ok=True)

# ---------------------------------------------------------
# Part 1: Attack Intent Classifier Training
# ---------------------------------------------------------

INTENT_CLASSES = ["Safe", "Credential Theft", "Banking Fraud", "Fake Shopping", "Malware Distribution", "Crypto Scam"]

def generate_intent_dataset(num_samples=1200):
    """
    Generates synthetic URL and DOM feature vectors matching 6 intent categories:
    Features:
      0: url_length (normalized)
      1: hostname_length (normalized)
      2: is_ip (0 or 1)
      3: subdomain_count (normalized)
      4: hyphen_count (normalized)
      5: at_symbol_count (0 or 1)
      6: hidden_iframes_count (normalized)
      7: has_password_forms (0 or 1)
      8: sensitive_keyword_count (normalized)
    """
    X = []
    y = []
    
    for _ in range(num_samples):
        # Choose a class
        cls = random.choice(range(len(INTENT_CLASSES)))
        
        # Initialize default "Safe" features
        feat = [
            random.uniform(0.1, 0.4), # url_length
            random.uniform(0.1, 0.3), # hostname_length
            0.0,                      # is_ip
            random.uniform(0.0, 0.2), # subdomain_count
            random.uniform(0.0, 0.1), # hyphen_count
            0.0,                      # at_symbol_count
            0.0,                      # hidden_iframes
            0.0,                      # has_password_forms
            0.0                       # sensitive_keyword_count
        ]
        
        if cls == 1: # Credential Theft
            feat[0] = random.uniform(0.6, 0.9)  # Long URLs
            feat[7] = 1.0                       # Has password form
            feat[8] = random.uniform(0.5, 1.0)  # Sensitive words ('login', 'verify')
            feat[3] = random.uniform(0.5, 0.8)  # Deep subdomains
        elif cls == 2: # Banking Fraud
            feat[0] = random.uniform(0.5, 0.8)
            feat[1] = random.uniform(0.4, 0.7)
            feat[8] = random.uniform(0.6, 1.0)  # Keywords ('chase', 'secure', 'signin')
            feat[4] = random.uniform(0.4, 0.8)  # Domain hyphens (typosquatting)
            feat[7] = 1.0
        elif cls == 3: # Fake Shopping
            feat[0] = random.uniform(0.4, 0.7)
            feat[8] = random.uniform(0.4, 0.8)  # Keywords ('deals', 'discount', 'free')
            feat[4] = random.uniform(0.3, 0.7)
        elif cls == 4: # Malware Distribution
            feat[2] = 1.0 if random.random() > 0.3 else 0.0 # IP hostnames
            feat[6] = random.uniform(0.5, 1.0)  # Hidden iframes
            feat[0] = random.uniform(0.5, 0.9)
        elif cls == 5: # Crypto Scam
            feat[0] = random.uniform(0.6, 0.9)
            feat[8] = random.uniform(0.7, 1.0)  # Keywords ('wallet', 'crypto', 'gift')
            feat[5] = 1.0 if random.random() > 0.4 else 0.0 # '@' symbol redirects
            
        X.append(feat)
        y.append(cls)
        
    return np.array(X), np.array(y)

class SoftmaxClassifier:
    """
    Multi-class Softmax regression (Single layer neural network) trained via GD.
    """
    def __init__(self, input_dim, num_classes):
        self.W = np.zeros((input_dim, num_classes))
        self.b = np.zeros(num_classes)
        
    def softmax(self, z):
        exp_z = np.exp(z - np.max(z, axis=1, keepdims=True))
        return exp_z / np.sum(exp_z, axis=1, keepdims=True)
        
    def train(self, X, y, epochs=1500, lr=0.1):
        num_samples = X.shape[0]
        
        # Convert y to one-hot encoding
        one_hot = np.zeros((num_samples, self.W.shape[1]))
        one_hot[np.arange(num_samples), y] = 1.0
        
        for epoch in range(epochs):
            # Forward pass
            scores = np.dot(X, self.W) + self.b
            probs = self.softmax(scores)
            
            # Loss (Cross-Entropy)
            loss = -np.sum(one_hot * np.log(probs + 1e-15)) / num_samples
            
            # Gradients
            dz = (probs - one_hot) / num_samples
            dW = np.dot(X.T, dz)
            db = np.sum(dz, axis=0)
            
            # Updates
            self.W -= lr * dW
            self.b -= lr * db
            
            if epoch % 300 == 0:
                print(f"  Intent Epoch {epoch:4d} | Cross-Entropy Loss: {loss:.4f}")
                
    def predict(self, X):
        scores = np.dot(X, self.W) + self.b
        probs = self.softmax(scores)
        return np.argmax(probs, axis=1), np.max(probs, axis=1)

# ---------------------------------------------------------
# Part 2: NLP Scam Language Detector Training
# ---------------------------------------------------------

SCAM_CATEGORIES = ["Safe Text", "Greed", "Urgency", "Fear"]

# Sample dataset text phrases representing categories
TEXT_CORPUS = [
    # Safe Text (Class 0)
    ("Welcome to our official customer documentation and guides page.", 0),
    ("Please read our privacy policy and terms of service before registering.", 0),
    ("Our open source project is hosted on GitHub for community contributions.", 0),
    ("Read the latest research papers published in the Cybersecurity Journal.", 0),
    ("Check out our new catalog of organic items available for delivery.", 0),
    ("To sign up, insert your username and complete email verification.", 0),
    
    # Greed/Fake Rewards (Class 1)
    ("Congratulations! You won a free target giftcard. Claim your reward now!", 1),
    ("Double your bitcoin today. Transfer funds to receive a 200% match guarantee.", 1),
    ("You are the lucky visitor of the day! Click here to redeem your free iPad reward.", 1),
    ("Earn free passive income. Sign up now for guaranteed cash cash rewards.", 1),
    ("Claim your cash prize. Click here to confirm your details and withdraw cash.", 1),
    
    # Urgency (Class 2)
    ("Alert: Your account will be locked permanently within 24 hours. Verify now.", 2),
    ("Limited-time deal! Only 5 minutes left to register and secure your discount.", 2),
    ("Immediate action required: Complete details now or your portal expires.", 2),
    ("Flash sale ending in seconds. Complete transaction immediately.", 2),
    ("Your subscription renewal has failed. Update immediately before account suspension.", 2),
    
    # Fear/Account Suspension (Class 3)
    ("Unauthorized login detected. Account suspended for security reasons. Signin.", 3),
    ("Warning: Police alert on your IP address. Resolve fine immediately to avoid arrest.", 3),
    ("Security breach: Your passwords have been exposed. Verify security setup immediately.", 3),
    ("Critical warning: Your banking access has been blocked. Sign in to recover files.", 3),
    ("Action needed: We detected suspicious billing transactions. Access restricted.", 3)
]

def build_vocabulary(corpus):
    """
    Creates a unique index of lowercased words from the corpus, ignoring short particles.
    """
    words = []
    for text, _ in corpus:
        # Simple tokenization
        tokens = re.findall(r"\b[a-zA-Z]{3,}\b", text.lower())
        words.extend(tokens)
        
    vocab = list(sorted(set(words)))
    # Map word -> index
    vocab_map = {word: i for i, word in enumerate(vocab)}
    return vocab_map

import re

def text_to_bow(text: str, vocab_map: dict) -> np.ndarray:
    """
    Converts a text string to a normalized Bag of Words feature vector.
    """
    vector = np.zeros(len(vocab_map))
    tokens = re.findall(r"\b[a-zA-Z]{3,}\b", text.lower())
    for t in tokens:
        if t in vocab_map:
            vector[vocab_map[t]] += 1.0
            
    # Normalize to avoid scale issues
    norm = np.linalg.norm(vector)
    if norm > 0:
        vector = vector / norm
    return vector

# ---------------------------------------------------------
# Training Orchestration
# ---------------------------------------------------------

def main():
    print("=" * 60)
    print("SENTINEL AI - TRAINING NLP & INTENT CLASSIFIERS")
    print("=" * 60)

    # 1. Train Intent Classifier
    print("\n[Step 1] Preparing Intent Classifier Dataset...")
    X_intent, y_intent = generate_intent_dataset(1500)
    
    # Split
    split = int(0.8 * len(X_intent))
    X_train, X_test = X_intent[:split], X_intent[split:]
    y_train, y_test = y_intent[:split], y_intent[split:]
    
    print("Training Intent Softmax Neural Net Classifier...")
    clf_intent = SoftmaxClassifier(input_dim=9, num_classes=len(INTENT_CLASSES))
    clf_intent.train(X_train, y_train, epochs=1200, lr=0.2)
    
    # Predict and evaluate
    preds, confs = clf_intent.predict(X_test)
    accuracy = np.mean(preds == y_test)
    print(f"Intent Classifier Test Set Accuracy: {accuracy*100:.2f}%")
    
    # Save Intent model weights
    intent_data = {
        "W": clf_intent.W.tolist(),
        "b": clf_intent.b.tolist(),
        "classes": INTENT_CLASSES
    }
    with open(INTENT_MODEL_PATH, "w") as f:
        json.dump(intent_data, f, indent=2)
    print(f"Saved Intent weights to {INTENT_MODEL_PATH}")

    # 2. Train NLP Scam Classifier
    print("\n[Step 2] Building Vocabulary and BOW representation...")
    vocab_map = build_vocabulary(TEXT_CORPUS)
    print(f"Vocabulary built: {len(vocab_map)} unique tokens.")
    
    # Save vocabulary
    with open(VOCAB_PATH, "w") as f:
        json.dump(vocab_map, f, indent=2)
    
    # Build vectors
    X_nlp = []
    y_nlp = []
    for text, label in TEXT_CORPUS:
        X_nlp.append(text_to_bow(text, vocab_map))
        y_nlp.append(label)
        
    X_nlp = np.array(X_nlp)
    y_nlp = np.array(y_nlp)
    
    # To expand the small text corpus for training stability, we replicate it with slight noise
    X_expanded = []
    y_expanded = []
    for _ in range(30): # Replicate 30 times
        for i in range(len(X_nlp)):
            # Add slight random noise to vectors
            noise = np.random.uniform(0.0, 0.05, X_nlp[i].shape)
            X_expanded.append(X_nlp[i] + noise)
            y_expanded.append(y_nlp[i])
            
    X_expanded = np.array(X_expanded)
    y_expanded = np.array(y_expanded)
    
    print(f"Expanded NLP Dataset: {len(X_expanded)} samples.")
    
    # Train NLP Softmax model
    clf_nlp = SoftmaxClassifier(input_dim=len(vocab_map), num_classes=len(SCAM_CATEGORIES))
    clf_nlp.train(X_expanded, y_expanded, epochs=1000, lr=0.1)
    
    # Save NLP model weights
    nlp_data = {
        "W": clf_nlp.W.tolist(),
        "b": clf_nlp.b.tolist(),
        "classes": SCAM_CATEGORIES
    }
    with open(NLP_MODEL_PATH, "w") as f:
        json.dump(nlp_data, f, indent=2)
    print(f"Saved NLP weights to {NLP_MODEL_PATH}")
    print("\nTraining execution complete. All AI configurations ready!")

if __name__ == "__main__":
    main()
