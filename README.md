# AI Phishing Email Detector

## Overview
This project is a beginner-friendly Python security tool that analyzes email text for common phishing indicators.

It uses a lightweight scoring system to flag suspicious language, credential requests, link pressure, and financial urgency. The goal is to show a practical mix of cybersecurity awareness, automation, and simple AI-style decision logic.

## Features
- CLI-based phishing email analysis
- Risk scoring with `Low Risk`, `Suspicious`, or `Likely Phishing`
- Explanation of why the email was flagged
- Support for direct message input or text file input
- Optional JSON export for structured output

## Example Usage
Analyze a message directly:

```bash
python detector.py -m "Urgent! Verify your account immediately by clicking this link."
```

Analyze an email from a text file:

```bash
python detector.py -f sample_email.txt
```

Save the result to JSON:

```bash
python detector.py -f sample_email.txt -o result.json
```

## CLI Options
- `-m`, `--message`: email text to analyze
- `-f`, `--file`: path to a text file containing the email content
- `-o`, `--output`: optional path to save JSON results

## Sample Output
```text
-------------------------------------------------------
AI Phishing Email Detector
-------------------------------------------------------
Classification : Likely Phishing
Confidence     : High
Risk Score     : 9

Findings:
- urgent_language: Uses urgent language to pressure the reader.
  Matched terms: urgent, immediately
- credential_request: Asks for account credentials or identity verification.
  Matched terms: verify your account
- suspicious_link_language: Contains language that pushes the user toward a link.
  Matched terms: click here
```

## Why This Project Matters
- Demonstrates practical cybersecurity awareness
- Shows Python CLI development skills
- Uses explainable scoring logic instead of a black-box result
- Adds an AI/security themed project to a beginner GitHub portfolio

## Limitations
- This version uses weighted phishing indicators, not a trained machine learning model
- It should be treated as a beginner detection tool, not a production email security system

## Author
**Ryadh Seddiki**  
Cybersecurity Student | Network and Application Security Enthusiast  
GitHub: [ryadhsed6](https://github.com/ryadhsed6)

## Disclaimer
This tool is for educational purposes only.
