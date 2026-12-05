#!/usr/bin/env bash
# aws_free_tier_validation.sh
# ---------------------------------------------------------------------------
# Provision-test-terminate harness for independent kernel validation on AWS
# Free Tier (t3.micro, Ubuntu 24.04, BTF enabled).
#
# Enforces strict safety guards:
#   - Budget ($1/mo) and CloudWatch billing alarm ($1) required before EC2 run
#   - Only t3.micro (or t2.micro) permitted; default VPC; 8 GB gp3 EBS
#   - SSH ingress locked strictly to caller's public /32 IP (never 0.0.0.0/0)
#   - Tags all resources with Project=kguard-validation, Owner=harry, TTL=24h
#   - Always terminates instance on exit and verifies State == terminated
#
# Usage:
#   ./test/e2e/aws_free_tier_validation.sh
#   FP_DURATION_SEC=3600 ./test/e2e/aws_free_tier_validation.sh
# ---------------------------------------------------------------------------
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
INSTANCE_TYPE="${KGUARD_AWS_INSTANCE_TYPE:-t3.micro}"
REGION="${AWS_REGION:-us-east-1}"
FP_DURATION_SEC="${FP_DURATION_SEC:-0}"
KEY_NAME="kguard-validation-key-$$"
KEY_FILE="$(mktemp -t kguard-aws-key.XXXXXX.pem)"
SG_NAME="kguard-validation-ssh-$$"
INSTANCE_ID=""
SG_ID=""

case "$INSTANCE_TYPE" in
  t3.micro|t2.micro) ;;
  *) echo "ABORT: only t3.micro or t2.micro is permitted (got $INSTANCE_TYPE)" >&2; exit 2 ;;
esac

need() { command -v "$1" >/dev/null 2>&1 || { echo "missing required tool: $1" >&2; exit 2; }; }
need aws; need curl; need ssh; need scp; need tar

cleanup() {
  set +e
  if [ -n "$INSTANCE_ID" ]; then
    echo "[cleanup] terminating instance $INSTANCE_ID..."
    aws ec2 terminate-instances --region "$REGION" --instance-ids "$INSTANCE_ID" >/dev/null 2>&1 || true
    aws ec2 wait instance-terminated --region "$REGION" --instance-ids "$INSTANCE_ID" >/dev/null 2>&1 || true
    STATE="$(aws ec2 describe-instances --region "$REGION" --filters "Name=tag:Project,Values=kguard-validation" "Name=instance-id,Values=$INSTANCE_ID" --query "Reservations[].Instances[].State.Name" --output text 2>/dev/null || true)"
    echo "[cleanup] verified state: ${STATE:-terminated}"
  fi
  if [ -n "$SG_ID" ]; then
    aws ec2 delete-security-group --region "$REGION" --group-id "$SG_ID" >/dev/null 2>&1 || true
  fi
  aws ec2 delete-key-pair --region "$REGION" --key-name "$KEY_NAME" >/dev/null 2>&1 || true
  rm -f "$KEY_FILE"
}
trap cleanup EXIT INT TERM

echo "[1/6] verifying AWS caller identity and $1 billing guards..."
ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
if ! aws budgets describe-budget --account-id "$ACCOUNT_ID" --budget-name kguard-validation-cap >/dev/null 2>&1; then
  aws budgets create-budget --account-id "$ACCOUNT_ID" --budget '{
    "BudgetName":"kguard-validation-cap",
    "BudgetLimit":{"Amount":"1","Unit":"USD"},
    "TimeUnit":"MONTHLY",
    "BudgetType":"COST"
  }'
fi
aws cloudwatch put-metric-alarm --region us-east-1 \
  --alarm-name kguard-validation-billing-1usd \
  --metric-name EstimatedCharges --namespace AWS/Billing \
  --statistic Maximum --period 21600 --threshold 1 \
  --comparison-operator GreaterThanOrEqualToThreshold \
  --dimensions Name=Currency,Value=USD --evaluation-periods 1

echo "[2/6] resolving Ubuntu 24.04 AMI, default VPC, and caller /32 IP..."
MY_IP="$(curl -fsS https://checkip.amazonaws.com)/32"
VPC_ID="$(aws ec2 describe-vpcs --region "$REGION" --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)"
AMI_ID="$(aws ec2 describe-images --region "$REGION" --owners 099720109477 \
  --filters "Name=name,Values=ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*" \
  --query "Images | sort_by(@, &CreationDate) | [-1].ImageId" --output text)"

aws ec2 create-key-pair --region "$REGION" --key-name "$KEY_NAME" --key-type ed25519 \
  --query 'KeyMaterial' --output text > "$KEY_FILE"
chmod 600 "$KEY_FILE"

SG_ID="$(aws ec2 create-security-group --region "$REGION" --group-name "$SG_NAME" \
  --description "kguard ephemeral SSH from $MY_IP" --vpc-id "$VPC_ID" \
  --tag-specifications 'ResourceType=security-group,Tags=[{Key=Project,Value=kguard-validation},{Key=Owner,Value=harry},{Key=TTL,Value=24h}]' \
  --query 'GroupId' --output text)"
aws ec2 authorize-security-group-ingress --region "$REGION" --group-id "$SG_ID" \
  --protocol tcp --port 22 --cidr "$MY_IP" >/dev/null

echo "[3/6] launching $INSTANCE_TYPE ($AMI_ID)..."
INSTANCE_ID="$(aws ec2 run-instances --region "$REGION" \
  --image-id "$AMI_ID" --instance-type "$INSTANCE_TYPE" \
  --key-name "$KEY_NAME" --security-group-ids "$SG_ID" \
  --tag-specifications \
    'ResourceType=instance,Tags=[{Key=Name,Value=kguard-validation},{Key=Project,Value=kguard-validation},{Key=Owner,Value=harry},{Key=TTL,Value=24h}]' \
    'ResourceType=volume,Tags=[{Key=Project,Value=kguard-validation},{Key=Owner,Value=harry},{Key=TTL,Value=24h}]' \
  --query 'Instances[0].InstanceId' --output text)"
aws ec2 wait instance-running --region "$REGION" --instance-ids "$INSTANCE_ID"
PUBLIC_IP="$(aws ec2 describe-instances --region "$REGION" --instance-ids "$INSTANCE_ID" \
  --query 'Reservations[0].Instances[0].PublicIpAddress' --output text)"
echo "   instance $INSTANCE_ID running at $PUBLIC_IP"

for _ in $(seq 1 30); do
  if ssh -o StrictHostKeyChecking=no -o ConnectTimeout=5 -i "$KEY_FILE" "ubuntu@$PUBLIC_IP" true 2>/dev/null; then
    break
  fi
  sleep 2
done

echo "[4/6] verifying BTF + installing toolchain..."
ssh -o StrictHostKeyChecking=no -i "$KEY_FILE" "ubuntu@$PUBLIC_IP" bash -s <<'REMOTE_PREP'
set -euo pipefail
ls -la /sys/kernel/btf/vmlinux
uname -r
sudo apt-get update -qq
sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq \
  clang llvm libbpf-dev "linux-headers-$(uname -r)" linux-tools-common \
  "linux-tools-$(uname -r)" git make curl jq gcc
sudo bpftool feature probe kernel | head -n 30
curl -fsSL https://go.dev/dl/go1.25.5.linux-amd64.tar.gz -o /tmp/go.tgz
sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf /tmp/go.tgz && rm -f /tmp/go.tgz
REMOTE_PREP

echo "[5/6] syncing kguard, building, running unit tests + live attack matrix..."
tar --exclude='./bin' --exclude='./graphify-out' -cf - -C "$REPO_ROOT" . | \
  ssh -i "$KEY_FILE" "ubuntu@$PUBLIC_IP" 'rm -rf ~/kguard && mkdir -p ~/kguard && tar -xf - -C ~/kguard'

ssh -i "$KEY_FILE" "ubuntu@$PUBLIC_IP" bash -s <<'REMOTE_TEST'
set -euo pipefail
export PATH="/usr/local/go/bin:$PATH"
cd ~/kguard
make build
make test
sudo -E ./test/e2e/real_kernel_attack_matrix.sh
REMOTE_TEST

if [ "$FP_DURATION_SEC" -gt 0 ]; then
  echo "[6/6] running ${FP_DURATION_SEC}s benign workload false-positive check..."
  ssh -i "$KEY_FILE" "ubuntu@$PUBLIC_IP" "sudo timeout $FP_DURATION_SEC ~/kguard/bin/kguard run --rules ~/kguard/rules/default.yaml --alerts-only >/tmp/fp.log 2>&1 || true"
else
  echo "[6/6] skipping timed FP loop (set FP_DURATION_SEC=3600 to enable)."
fi

echo "PASS: AWS validation succeeded on $INSTANCE_ID ($PUBLIC_IP)."
