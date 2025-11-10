# Anomaly Detector Agent Implementation Summary

## Files Created/Modified

### Core Components

1. **`app/core/anomaly/feature_store.py`** (New)
   - `FeatureStore` class for Redis-based streaming feature storage
   - Automatic trimming of old features based on time window
   - Methods: `add_feature()`, `get_features()`, `get_training_features()`

2. **`app/core/anomaly/model.py`** (New)
   - `AnomalyModel` class wrapping scikit-learn IsolationForest
   - Feature extraction and normalization
   - Model persistence (save/load)
   - Methods: `train()`, `predict()`, `predict_batch()`

3. **`app/core/anomaly/__init__.py`** (New)
   - Module exports

4. **`app/core/agents/anomaly_detector_agent.py`** (New)
   - `AnomalyDetectorAgent` implementation
   - Feature collection and model training
   - Anomaly scoring and alert creation
   - Top suspects tracking

5. **`app/core/config.py`** (Updated)
   - Added `anomaly_window_minutes` (default: 60)
   - Added `train_sample_size` (default: 10000)

6. **`app/core/redis_client.py`** (Updated)
   - Added `lpush()` and `lrange()` methods for list operations

7. **`app/main.py`** (Updated)
   - Added `POST /probe/feature` endpoint
   - Added `POST /anomaly/train` endpoint
   - Added `POST /anomaly/score` endpoint
   - Added `GET /anomaly/top_suspects` endpoint
   - Added `AnomalyDetectorAgent` to startup

### Evaluation & Training

8. **`evaluate_anomaly_detector.py`** (New)
   - Evaluation script with synthetic anomalies
   - Precision/recall/F1 score calculation
   - Confusion matrix generation
   - Top suspects reporting

9. **`generate_training_data.py`** (New)
   - Seed data generation script
   - Creates benign feature vectors for initial training

### Dependencies

10. **`requirements.txt`** (Updated)
    - Added `scikit-learn==1.4.0`
    - Added `numpy==1.26.3`

## API Endpoints

### POST `/probe/feature`
Accept feature vectors from bank application.

**Request:**
```json
{
  "ip": "192.168.1.1",
  "user_id": "user123",
  "endpoint": "/api/accounts",
  "payload_len": 1024,
  "resp_status": 200,
  "timestamp": "2024-01-15T10:30:00Z"
}
```

### POST `/anomaly/train`
Train the model on recent features.

**Query:** `?sample_size=10000`

**Response:**
```json
{
  "status": "success",
  "features_used": 5000,
  "sample_size": 10000,
  "contamination": 0.1,
  "training_count": 1
}
```

### POST `/anomaly/score`
Score a feature vector.

**Request:**
```json
{
  "ip": "192.168.1.1",
  "user_id": "user123",
  "endpoint": "/api/accounts",
  "payload_len": 1024,
  "resp_status": 200
}
```

**Response:**
```json
{
  "anomaly_score": -0.1234,
  "decision": "normal"
}
```

### GET `/anomaly/top_suspects`
Get top anomalous IPs and users.

**Query:** `?limit=20`

## Feature Engineering

Current features (normalized to 0-1):
- `payload_len`: Payload size (normalized, max 1MB)
- `resp_status`: Response status (2xx=0, 4xx=0.5, 5xx=1.0)
- `endpoint_hash`: Hashed endpoint
- `ip_hash`: Hashed IP address

## Model Details

- **Algorithm**: Isolation Forest
- **Contamination**: 0.1 (expects 10% anomalies)
- **N Estimators**: 100
- **Random State**: 42 (for reproducibility)

## Evaluation Metrics

The evaluation script generates:
- **Precision**: True positives / (TP + FP)
- **Recall**: True positives / (TP + FN)
- **F1 Score**: Harmonic mean of precision and recall
- **Confusion Matrix**: Detailed prediction breakdown

## Synthetic Anomalies

The evaluation script creates:
1. **Burst traffic**: Single IP making many requests
2. **Huge payloads**: 10-100 MB payloads
3. **Many endpoints**: Rapid access to many unique endpoints
4. **Error bursts**: Burst of server error responses

## Usage Workflow

1. **Seed training data:**
   ```bash
   python generate_training_data.py 10000
   ```

2. **Train model:**
   ```bash
   curl -X POST http://localhost:9000/anomaly/train?sample_size=10000
   ```

3. **Send features from bank app:**
   ```python
   requests.post("/probe/feature", json={...})
   ```

4. **Evaluate:**
   ```bash
   python evaluate_anomaly_detector.py
   ```

## Retraining Schedule

### Recommended:
- **Initial**: After collecting 10,000+ features
- **Daily**: Retrain on last 24 hours
- **Weekly**: Deep retraining with larger sample
- **After changes**: Retrain after app updates

### Automated:
```bash
# Cron job for daily retraining
0 2 * * * curl -X POST http://localhost:9000/anomaly/train
```

## Model Persistence

- **Save location**: `/app/data/anomaly_model.pkl`
- **Auto-load**: Model loads automatically on agent startup
- **Manual save**: Model saves automatically after training

## Features Implemented

✅ POST `/probe/feature` endpoint  
✅ Redis-based streaming feature store  
✅ IsolationForest model training  
✅ POST `/anomaly/train` endpoint  
✅ POST `/anomaly/score` endpoint  
✅ GET `/anomaly/top_suspects` endpoint  
✅ Model persistence (save/load)  
✅ Evaluation script with synthetic anomalies  
✅ Precision/recall/F1 metrics  
✅ Training data generation script  
✅ Configurable parameters (window, sample size)  

## Configuration

Environment variables:
- `ANOMALY_WINDOW_MINUTES=60` - Feature storage window
- `TRAIN_SAMPLE_SIZE=10000` - Training sample size

## Security Alerts

When anomaly detected:
- **Agent**: `anomaly_detector_agent`
- **Rule**: `anomaly_detected`
- **Severity**: `medium`
- **Snippet**: Contains score and feature details


