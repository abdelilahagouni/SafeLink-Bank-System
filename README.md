# SafeLink Bank – Secure Data Communication System

Student: **Abdelilah Agouni**  
Course: **Data Communication**  
University: **Karabük University – Computer Engineering**  
Instructor: **Prof. Dr. İlhami Muharrem ORAK**

## Overview

This project simulates a secure banking transaction system and focuses on **data communication and error detection**, not real money.

It includes:
- Two logical senders:
  - Sender 1: Mobile Banking client
  - Sender 2: ATM client
- One receiver:
  - SafeLink Verification Engine

## Features

- Simple in-memory account database (name, PIN, balance)
- PIN verification with masked input (`****`)
- Insufficient funds checks
- Error detection methods:
  - Parity bit
  - CRC16-CCITT
  - Internet Checksum
- Seven error injection types:
  - Bit flip
  - Character substitution
  - Character deletion
  - Character insertion
  - Character swapping
  - Multiple bit flips
  - Burst error
- Valid packets update balances
- Corrupted packets are logged to `fraud_log.txt`

## How to Compile (Windows, MSVC)

```bash
cl main.c
main.exe
