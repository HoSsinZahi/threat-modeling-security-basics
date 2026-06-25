# Threat Modeling Security Basics

Beginner-friendly Node.js API for learning threat modeling and basic API security controls.

## Project Overview

This project demonstrates how to build a simple Express API with:

- Assets
- Threats
- Trust boundaries
- Risk scoring
- Mitigations
- JWT protected routes
- Password hashing
- Input validation

It uses in-memory storage only, so data resets when the server restarts.

## What Threat Modeling Means

Threat modeling is the practice of identifying what you need to protect, how it could be attacked, and what controls reduce the risk.

In this project:

- An `asset` is something valuable, such as accounting documents.
- A `threat` is a possible attack, such as unauthorized access.
- A `trust boundary` is a point where data crosses between different levels of trust.
- `likelihood` estimates how likely a threat is.
- `impact` estimates how bad the damage would be.
- `riskScore` is calculated as `likelihood * impact`.
- `mitigation` is the control that lowers the risk.

## Installation

1. Install dependencies:

```bash
npm install
```

2. Create your environment file:

```bash
copy .env.example .env
```

3. Update `JWT_SECRET` in `.env`.

## Run The App

Start the server:

```bash
npm start
```

Run the tests:

```bash
npm test
```

## Environment Variables

- `PORT`: Port for the Express server. Defaults to `3000`.
- `JWT_SECRET`: Secret used to sign and verify JWTs.

## API Endpoints

### `GET /`

Returns project information, learning objectives, and available endpoints.

### `POST /register`

Register a user.

Request body:

```json
{
  "name": "string",
  "email": "string",
  "password": "string"
}
```

### `POST /login`

Login a user and return a JWT token.

Request body:

```json
{
  "email": "string",
  "password": "string"
}
```

### `GET /profile`

Protected route.

Header:

```text
Authorization: Bearer <token>
```

### `POST /threat-model`

Protected route for calculating risk.

Request body:

```json
{
  "systemName": "EVOLEO Flow",
  "asset": "Accounting documents",
  "trustBoundary": "Frontend to API",
  "threat": "Unauthorized access",
  "likelihood": 4,
  "impact": 5,
  "mitigation": "Use JWT authentication and role-based authorization"
}
```

Response includes:

- `riskScore`
- `riskLevel`

Risk levels:

- `1-5`: Low
- `6-12`: Medium
- `13-25`: High

### `GET /examples`

Returns 3 example threat models:

- Broken access control
- File upload abuse
- Token theft

### `GET /health`

Returns API status.

## Example `curl` Commands

### Register

```bash
curl -X POST http://localhost:3000/register -H "Content-Type: application/json" -d "{\"name\":\"Junior Analyst\",\"email\":\"analyst@example.com\",\"password\":\"Secret123!\"}"
```

### Login

```bash
curl -X POST http://localhost:3000/login -H "Content-Type: application/json" -d "{\"email\":\"analyst@example.com\",\"password\":\"Secret123!\"}"
```

### Threat Model

```bash
curl -X POST http://localhost:3000/threat-model -H "Content-Type: application/json" -H "Authorization: Bearer <token>" -d "{\"systemName\":\"EVOLEO Flow\",\"asset\":\"Accounting documents\",\"trustBoundary\":\"Frontend to API\",\"threat\":\"Unauthorized access\",\"likelihood\":4,\"impact\":5,\"mitigation\":\"Use JWT authentication and role-based authorization\"}"
```

### Profile

```bash
curl http://localhost:3000/profile -H "Authorization: Bearer <token>"
```

## Threat Modeling Concepts Learned

- Identifying valuable assets
- Listing likely threats
- Mapping trust boundaries
- Estimating risk using a simple score
- Choosing a practical mitigation
- Protecting endpoints with JWT

## Security Notes

- Passwords are hashed with `bcryptjs`
- Tokens are signed with `jsonwebtoken`
- Protected routes require `Authorization: Bearer <token>`
- Inputs are validated before use
- The API returns consistent JSON success and error responses
- Unknown routes return a JSON 404 response

## Testing Explanation

The test suite uses `Jest` and `Supertest` to verify:

- `GET /` returns `200`
- `GET /examples` returns `200`
- Registration succeeds
- Login succeeds
- Protected threat modeling blocks requests without a token
- Protected threat modeling returns `riskScore` and `riskLevel` with a valid token
- Unknown routes return `404`
