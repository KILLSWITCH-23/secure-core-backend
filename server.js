const express = require("express");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");
const cors = require("cors");
const { v4: uuidv4 } = require("uuid");

const app = express();
app.use(express.json());
app.use(cors());

const SECRET_KEY = "supersecurekey";
const users = [];
const messages = [];

// Register
app.post("/register", async (req, res) => {
  const { username, password } = req.body;

  const existingUser = users.find(u => u.username === username);
  if (existingUser) {
    return res.status(400).json({ message: "User already exists" });
  }

  const hashedPassword = await bcrypt.hash(password, 10);

  const newUser = {
    id: uuidv4(),
    username,
    password: hashedPassword
  };

  users.push(newUser);

  res.json({ message: "User registered successfully" });
});

// Login
app.post("/login", async (req, res) => {
  const { username, password } = req.body;

  const user = users.find(u => u.username === username);
  if (!user) {
    return res.status(400).json({ message: "Invalid credentials" });
  }

  const isValid = await bcrypt.compare(password, user.password);
  if (!isValid) {
    return res.status(400).json({ message: "Invalid credentials" });
  }

  const token = jwt.sign({ id: user.id }, SECRET_KEY, {
    expiresIn: "1h"
  });

  res.json({ token });
});

// Middleware
function authenticate(req, res, next) {
  const token = req.headers.authorization;

  if (!token) {
    return res.status(401).json({ message: "Access denied" });
  }

  try {
    const verified = jwt.verify(token, SECRET_KEY);
    req.user = verified;
    next();
  } catch {
    res.status(400).json({ message: "Invalid token" });
  }
}

// Send message
app.post("/message", authenticate, (req, res) => {
  const { text } = req.body;

  const newMessage = {
    id: uuidv4(),
    userId: req.user.id,
    text,
    timestamp: new Date()
  };

  messages.push(newMessage);

  res.json({ message: "Message sent" });
});

// Get messages
app.get("/messages", authenticate, (req, res) => {
  const userMessages = messages.filter(
    m => m.userId === req.user.id
  );

  res.json(userMessages);
});

const PORT = process.env.PORT || 3000;

app.listen(PORT, () => {
  console.log(`Server running on port ${PORT}`);
});
