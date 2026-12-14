# Xmas Tree

A Christmas tree for you to place gifts on it. Each gift contains a token, which can be anything like gift card redeem token.

Send user url to whom receives gifts, enable the tree from admin portal. Then, enjoy.

## Overview

### User page

| ![](doc/image/user-login.png) | ![](doc/image/user-xmas-tree.png) | ![](doc/image/user-unwrap-gift.png) |
|:---:|:---:|:---:|

### Admin page

| ![](doc/image/admin-login.png) | ![](doc/image/admin-portal.png) |
|:---:|:---:|

## Requirement

Python 3.12+

## How to deploy

First install pypi dependencies:

```bash
pip install -r requirements.txt
```

Then launch the server:

```bash
python3 src/server.py config.json
```

About config.json, you can see src/config.example.jsonc.

Configure strong admin and user passwords is suggested.

## Security concern

Admin password and user password should be secured enough (especially admin password).

All gifts will be distributed to web client once user logged in. So it is better to enable the tree (through admin portal) right after your gift recipient opened its page and is ready.

## AI used

This project is designed by a real person, and vibe-coded with GPT-6.3 Astra, harnessed by OpenCode v2.5.1 (TUI).
