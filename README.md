\# Zero-Trust AWS VPC



A Python tool that builds a zero-trust network architecture in AWS

using boto3 — enforcing strict tier-to-tier access control instead

of relying on IP ranges or implicit trust.



\## What it does



\- Creates a VPC with separate public and private subnets

\- Sets up route tables so the private subnet has zero internet access

\- Adds free VPC gateway endpoints for S3 and DynamoDB (no internet needed)

\- Builds a strict 3-tier security group chain:

&#x20; Internet -> Web tier (443) -> App tier (8080) -> Database tier (5432)

\- Verifies no unintended public access rules exist



\## Zero-trust principles demonstrated



\- Deny-by-default networking — nothing is allowed unless explicitly permitted

\- Security-group-to-security-group rules instead of IP ranges

\- Private subnet has no direct route to the internet

\- AWS services reached via private endpoints, not the public internet



\## Tech stack



\- Python 3.12

\- boto3 (AWS SDK)

\- rich (terminal output)

\- python-dotenv (credential management)



\## Setup



1\. Clone the repo

2\. Install dependencies

&#x20;   pip install boto3 python-dotenv rich

3\. Create a .env file (never commit this)

&#x20;   AWS\_ACCESS\_KEY\_ID=your\_key

&#x20;   AWS\_SECRET\_ACCESS\_KEY=your\_secret

&#x20;   AWS\_DEFAULT\_REGION=ap-southeast-2

4\. Run phases in order

&#x20;   python phase1\_vpc\_foundation.py

&#x20;   python phase2\_vpc\_endpoints.py

&#x20;   python phase3\_security\_groups.py



\## Project status



\- \[x] Phase 1 — VPC and subnet foundation

\- \[x] Phase 2 — Private VPC endpoints

\- \[x] Phase 3 — Strict security groups

\- \[x] Phase 4 — Python zero-trust validator



\## Cost note



All resources used in this project are free-tier eligible.

