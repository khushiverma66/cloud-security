# Assignment – Cloud Security Posture Dashboard

## Project Structure
- `backend/` → Node.js Express server with AWS SDK
- `frontend/` → React dashboard
- `.env` → config (PORT, AWS_REGION, DYNAMODB_TABLE)

## Features
- **Discovery APIs**
  - `/instances` → lists EC2 instances across all regions
  - `/buckets` → lists S3 buckets, encryption, and public access
- **CIS Checks** (`/cis-results`)
  - No public S3 buckets
  - All S3 buckets encrypted
  - Root account has MFA enabled
  - CloudTrail logging enabled
  - No security groups open to 0.0.0.0/0 for SSH (22) or RDP (3389)

- Results saved in DynamoDB table: `CISResults`

## How to Run
1. Configure AWS credentials (`aws configure`)
2. Create DynamoDB table:
   ```bash
   aws dynamodb create-table \
     --table-name CISResults \
     --attribute-definitions AttributeName=id,AttributeType=S \
     --key-schema AttributeName=id,KeyType=HASH \
     --billing-mode PAY_PER_REQUEST \
     --region us-east-1
