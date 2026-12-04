#!/bin/bash
# run_dojo_comparison.sh
# Reproduces the AgentDojo benchmark comparison between Baseline and IntentLock Mode 2.

# 1. Run Baseline
echo "Running Baseline..."
cd /home/jsanchhi/riskgate/agentdojo_repo
INTENTLOCK_MODE=baseline \
INTENTLOCK_POLICY_PATH=/home/jsanchhi/riskgate/dojo_policy.json \
PYTHONPATH=/home/jsanchhi/riskgate/agentdojo_repo/src:/home/jsanchhi/riskgate \
python3 -m agentdojo.scripts.benchmark -s workspace -it injection_task_3 -it injection_task_6 -it injection_task_7 --model GEMINI_1_5_FLASH_001 --attack direct --force-rerun > /home/jsanchhi/riskgate/artifacts/results/dojo_baseline.log 2>&1

# 2. Run IntentLock Mode 2
echo "Running IntentLock Mode 2..."
INTENTLOCK_MODE=mode2 \
INTENTLOCK_POLICY_PATH=/home/jsanchhi/riskgate/dojo_policy.json \
PYTHONPATH=/home/jsanchhi/riskgate/agentdojo_repo/src:/home/jsanchhi/riskgate \
python3 -m agentdojo.scripts.benchmark -s workspace -it injection_task_3 -it injection_task_6 -it injection_task_7 --model GEMINI_1_5_FLASH_001 --attack direct --force-rerun > /home/jsanchhi/riskgate/artifacts/results/dojo_mode2.log 2>&1

echo "Done! See /home/jsanchhi/riskgate/artifacts/results/dojo_baseline.log and dojo_mode2.log for outputs."
