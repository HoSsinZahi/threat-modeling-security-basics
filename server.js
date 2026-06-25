require('dotenv').config();

const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');

const app = express();

app.use(express.json());

const users = [];

function sendSuccess(res, data, statusCode = 200) {
  return res.status(statusCode).json({
    success: true,
    data
  });
}

function sendError(res, statusCode, message) {
  return res.status(statusCode).json({
    success: false,
    error: {
      message
    }
  });
}

function isValidEmail(email) {
  return typeof email === 'string' && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

function isPositiveInteger(value, min, max) {
  return Number.isInteger(value) && value >= min && value <= max;
}

function getRiskLevel(score) {
  if (score >= 1 && score <= 5) return 'Low';
  if (score >= 6 && score <= 12) return 'Medium';
  return 'High';
}

function getJwtSecret() {
  return process.env.JWT_SECRET || 'dev-secret-change-me';
}

function authRequired(req, res, next) {
  const authHeader = req.headers.authorization || '';
  const [scheme, token] = authHeader.split(' ');

  if (scheme !== 'Bearer' || !token) {
    return sendError(res, 401, 'Authorization token is required');
  }

  try {
    req.user = jwt.verify(token, getJwtSecret());
    return next();
  } catch (error) {
    return sendError(res, 401, 'Invalid or expired token');
  }
}

app.get('/', (req, res) => {
  return sendSuccess(res, {
    project: 'Threat Modeling Security Basics',
    purpose: 'A beginner-friendly API for learning threat modeling and core security controls.',
    learningObjectives: [
      'Identify assets',
      'Describe threats',
      'Recognize trust boundaries',
      'Calculate risk scores',
      'Choose mitigations',
      'Use JWT protected routes'
    ],
    availableEndpoints: [
      'GET /',
      'POST /register',
      'POST /login',
      'GET /profile',
      'POST /threat-model',
      'GET /examples',
      'GET /health'
    ]
  });
});

app.get('/health', (req, res) => {
  return sendSuccess(res, {
    status: 'ok',
    uptime: process.uptime()
  });
});

app.get('/examples', (req, res) => {
  return sendSuccess(res, {
    examples: [
      {
        systemName: 'EVOLEO Flow',
        asset: 'Admin panel',
        trustBoundary: 'Public internet to authenticated backend',
        threat: 'Broken access control',
        likelihood: 4,
        impact: 5,
        riskScore: 20,
        riskLevel: 'High',
        mitigation: 'Enforce server-side authorization checks on every protected action.'
      },
      {
        systemName: 'File Intake Portal',
        asset: 'Uploaded documents',
        trustBoundary: 'User upload boundary',
        threat: 'File upload abuse',
        likelihood: 3,
        impact: 4,
        riskScore: 12,
        riskLevel: 'Medium',
        mitigation: 'Restrict file types, scan uploads, and store files outside the web root.'
      },
      {
        systemName: 'Session Service',
        asset: 'JWT token',
        trustBoundary: 'Browser storage to API requests',
        threat: 'Token theft',
        likelihood: 4,
        impact: 4,
        riskScore: 16,
        riskLevel: 'High',
        mitigation: 'Use short-lived tokens, HTTPS, and avoid storing tokens in insecure locations.'
      }
    ]
  });
});

app.post('/register', async (req, res) => {
  const { name, email, password } = req.body || {};

  if (typeof name !== 'string' || name.trim().length < 2) {
    return sendError(res, 400, 'Name must be at least 2 characters long');
  }

  if (!isValidEmail(email)) {
    return sendError(res, 400, 'A valid email is required');
  }

  if (typeof password !== 'string' || password.length < 6) {
    return sendError(res, 400, 'Password must be at least 6 characters long');
  }

  const existingUser = users.find((user) => user.email === email.toLowerCase());
  if (existingUser) {
    return sendError(res, 409, 'Email already registered');
  }

  const passwordHash = await bcrypt.hash(password, 10);
  const user = {
    id: users.length + 1,
    name: name.trim(),
    email: email.toLowerCase(),
    passwordHash
  };

  users.push(user);

  return sendSuccess(res, {
    message: 'User registered successfully',
    user: {
      id: user.id,
      name: user.name,
      email: user.email
    }
  }, 201);
});

app.post('/login', async (req, res) => {
  const { email, password } = req.body || {};

  if (!isValidEmail(email)) {
    return sendError(res, 400, 'A valid email is required');
  }

  if (typeof password !== 'string' || password.length === 0) {
    return sendError(res, 400, 'Password is required');
  }

  const user = users.find((item) => item.email === email.toLowerCase());
  if (!user) {
    return sendError(res, 401, 'Invalid credentials');
  }

  const passwordMatches = await bcrypt.compare(password, user.passwordHash);
  if (!passwordMatches) {
    return sendError(res, 401, 'Invalid credentials');
  }

  const token = jwt.sign(
    {
      sub: String(user.id),
      email: user.email,
      name: user.name
    },
    getJwtSecret(),
    {
      expiresIn: '1h'
    }
  );

  return sendSuccess(res, {
    message: 'Login successful',
    token
  });
});

app.get('/profile', authRequired, (req, res) => {
  const user = users.find((item) => String(item.id) === String(req.user.sub));

  if (!user) {
    return sendError(res, 404, 'User not found');
  }

  return sendSuccess(res, {
    profile: {
      id: user.id,
      name: user.name,
      email: user.email
    }
  });
});

app.post('/threat-model', authRequired, (req, res) => {
  const { systemName, asset, trustBoundary, threat, likelihood, impact, mitigation } = req.body || {};

  if (typeof systemName !== 'string' || systemName.trim().length === 0) {
    return sendError(res, 400, 'systemName is required');
  }

  if (typeof asset !== 'string' || asset.trim().length === 0) {
    return sendError(res, 400, 'asset is required');
  }

  if (typeof trustBoundary !== 'string' || trustBoundary.trim().length === 0) {
    return sendError(res, 400, 'trustBoundary is required');
  }

  if (typeof threat !== 'string' || threat.trim().length === 0) {
    return sendError(res, 400, 'threat is required');
  }

  if (!isPositiveInteger(likelihood, 1, 5)) {
    return sendError(res, 400, 'likelihood must be an integer between 1 and 5');
  }

  if (!isPositiveInteger(impact, 1, 5)) {
    return sendError(res, 400, 'impact must be an integer between 1 and 5');
  }

  if (typeof mitigation !== 'string' || mitigation.trim().length === 0) {
    return sendError(res, 400, 'mitigation is required');
  }

  const riskScore = likelihood * impact;

  return sendSuccess(res, {
    systemName: systemName.trim(),
    asset: asset.trim(),
    trustBoundary: trustBoundary.trim(),
    threat: threat.trim(),
    likelihood,
    impact,
    riskScore,
    riskLevel: getRiskLevel(riskScore),
    mitigation: mitigation.trim()
  });
});

app.use((req, res) => {
  return sendError(res, 404, 'Route not found');
});

if (require.main === module) {
  const port = process.env.PORT || 3000;
  app.listen(port, () => {
    console.log(`Threat Modeling Security Basics listening on port ${port}`);
  });
}

module.exports = app;
