const crypto = require('crypto');
const { exec } = require('child_process');

const JWT_SECRET = 'hardcoded_demo_jwt_secret_12345';

// 1. SQL Injection via string concatenation
function getUserQuery(username) {
  return "SELECT * FROM users WHERE username = '" + username + "'";
}

// 2. Command Injection
function pingHost(req, res) {
  const host = req.query.host;
  exec(`ping -c 1 ${host}`, (err, stdout) => {
    res.send(stdout);
  });
}

// 3. Reflected XSS
function greetUser(req, res) {
  res.send(`<h1>Welcome ${req.query.name}</h1>`);
}

// 4. Weak Hash Algorithm (MD5)
function hashToken(token) {
  return crypto.createHash('md5').update(token).digest('hex');
}

// 5. Dynamic Code Execution
function runDynamic(expr) {
  return eval(expr);
}

module.exports = { JWT_SECRET, getUserQuery, pingHost, greetUser, hashToken, runDynamic };
