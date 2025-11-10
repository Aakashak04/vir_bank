# Anomaly Detector Agent

## Overview

The Anomaly Detector agent uses machine learning (Isolation Forest) to detect anomalous patterns in request traffic. It analyzes features like IP addresses, user IDs, endpoints, payload sizes, and response statuses to identify suspicious behavior.

## Configuration

Environment variables:

- `ANOMALY_WINDOW_MINUTES=60` - Time window for feature storage (default: 60 minutes)
- `TRAIN_SAMPLE_SIZE=10000` - Number of features to use for training (default: 10000)

## API Endpoints

### POST `/probe/feature`

Accept feature vectors from the bank application.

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

**Response:**
```json
{
  "feature_stored": true,
  "anomaly_score": -0.1234,
  "decision": "normal"
}
```

### POST `/anomaly/train`

Train the anomaly detection model on recent features.

**Query Parameters:**
- `sample_size` (optional) - Number of features to use (default: from config)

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

Score a feature vector for anomalies.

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

**Query Parameters:**
- `limit` (optional) - Number of results per category (default: 20)

**Response:**
```json
{
  "top_ips": [
    {"ip": "10.0.0.1", "avg_score": -0.5, "count": 15}
  ],
  "top_users": [
    {"user_id": "user123", "avg_score": -0.4, "count": 8}
  ]
}
```

## Usage Workflow

### 1. Seed Training Data

Generate initial training data:

```bash
cd defender/backend
python generate_training_data.py 10000
```

### 2. Train Model

Train the model on collected features:

```bash
curl -X POST http://localhost:9000/anomaly/train?sample_size=10000
```

### 3. Send Features

Bank application sends features:

```python
import requests

response = requests.post(
    "http://defender-backend:9000/probe/feature",
    json={
        "ip": client_ip,
        "user_id": user_id,
        "endpoint": request.path,
        "payload_len": len(request.body),
        "resp_status": response.status_code
    }
)
```

### 4. Evaluate Model

Run evaluation script:

```bash
python evaluate_anomaly_detector.py
```

## Evaluation

The evaluation script (`evaluate_anomaly_detector.py`) creates synthetic anomalies:

- **Burst traffic**: Single IP making many requests
- **Huge payloads**: Requests with 10-100 MB payloads
- **Many endpoints**: Rapid access to many different endpoints
- **Error bursts**: Burst of server error responses

It calculates:
- **Precision**: True positives / (True positives + False positives)
- **Recall**: True positives / (True positives + False negatives)
- **F1 Score**: Harmonic mean of precision and recall
- **Confusion Matrix**: Detailed breakdown of predictions

## Retraining Schedule

### Recommended Schedule

1. **Initial Training**: After collecting 10,000+ benign features
2. **Daily Retraining**: Retrain daily on last 24 hours of traffic
3. **Weekly Deep Training**: Weekly retraining with larger sample size
4. **After Major Changes**: Retrain after significant application changes

### Automated Retraining

Use a cron job or scheduler:

```bash
# Daily retraining at 2 AM
0 2 * * * curl -X POST http://localhost:9000/anomaly/train
```

Or use a Python script:

```python
import schedule
import requests

def retrain_model():
    response = requests.post("http://localhost:9000/anomaly/train")
    print(f"Retraining: {response.json()}")

schedule.every().day.at("02:00").do(retrain_model)

while True:
    schedule.run_pending()
    time.sleep(60)
```

## Model Persistence

The trained model is automatically saved to:
- `/app/data/anomaly_model.pkl` (in container)
- `./defender/data/anomaly_model.pkl` (on host)

The model is loaded automatically on agent startup.

## Feature Engineering

Current features:
- `payload_len`: Normalized payload length (0-1, max 1MB)
- `resp_status`: Encoded response status (2xx=0, 4xx=0.5, 5xx=1.0)
- `endpoint_hash`: Hashed endpoint normalized to 0-1
- `ip_hash`: Hashed IP normalized to 0-1

## Security Alerts

When an anomaly is detected, a security alert is created:

- **Agent**: `anomaly_detector_agent`
- **Rule**: `anomaly_detected`
- **Severity**: `medium`
- **Snippet**: Contains anomaly score and feature details

View alerts via: `GET /agents/status`

## Performance Considerations

- **Feature Storage**: Redis lists for fast streaming
- **Model Training**: Typically 1-5 seconds for 10,000 features
- **Scoring**: < 1ms per feature
- **Memory**: Model size ~1-2 MB

## Best Practices

1. **Collect diverse training data** - Include various endpoints, users, IPs
2. **Regular retraining** - Keep model current with traffic patterns
3. **Monitor precision/recall** - Adjust contamination parameter if needed
4. **Review top suspects** - Investigate flagged IPs/users manually
5. **Combine with other agents** - Use anomaly detection alongside WAF, Auth Guard, etc.


