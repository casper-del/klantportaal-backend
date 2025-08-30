require("dotenv").config();
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const multer = require("multer");
const path = require("path");

const { PrismaClient } = require("@prisma/client");
const prisma = new PrismaClient();

const app = express();
const PORT = process.env.PORT || 3001;

// Middleware
app.use(express.json());
app.use(cors());
app.use(helmet());

// Rate limiting
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
});
app.use(limiter);

// Auth middleware
function authenticateToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];
  if (!token) return res.sendStatus(401);

  jwt.verify(token, process.env.JWT_SECRET, (err, user) => {
    if (err) return res.sendStatus(403);
    req.user = user;
    next();
  });
}

// ============ AUTH ROUTES ============

// Admin login
app.post("/api/auth/admin/login", async (req, res) => {
  const { email, password } = req.body;
  try {
    const user = await prisma.user.findUnique({ where: { email } });
    if (!user || user.role !== "ADMIN") {
      return res.status(401).json({ error: "Invalid credentials" });
    }
    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ error: "Invalid credentials" });

    const token = jwt.sign(
      { userId: user.id, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: "1d" }
    );

    res.json({ token, user });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Login failed" });
  }
});

// Client login
app.post("/api/auth/client/login", async (req, res) => {
  const { email, password } = req.body;
  try {
    const user = await prisma.user.findUnique({ where: { email } });
    if (!user || user.role !== "CLIENT") {
      return res.status(401).json({ error: "Invalid credentials" });
    }
    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ error: "Invalid credentials" });

    const token = jwt.sign(
      { userId: user.id, role: user.role },
      process.env.JWT_SECRET,
      { expiresIn: "1d" }
    );

    res.json({ token, user });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Login failed" });
  }
});

// ============ ADMIN ROUTES ============
app.get("/api/admin/clients", authenticateToken, async (req, res) => {
  if (req.user.role !== "ADMIN") return res.sendStatus(403);
  const clients = await prisma.client.findMany({
    include: {
      user: true,
      _count: { select: { salesReps: true, invoices: true } },
    },
  });
  res.json(clients);
});

app.post("/api/admin/clients", authenticateToken, async (req, res) => {
  if (req.user.role !== "ADMIN") return res.sendStatus(403);
  const { name, contactName, email, password } = req.body;
  try {
    const hash = await bcrypt.hash(password, 10);
    const user = await prisma.user.create({
      data: { email, password: hash, name: contactName, role: "CLIENT" },
    });
    const client = await prisma.client.create({
      data: { name, contactName, userId: user.id },
    });
    res.json(client);
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Failed to create client" });
  }
});

// ============ CLIENT ROUTES ============

// CRM configuratie opslaan
app.post("/api/client/teamleader/config", authenticateToken, async (req, res) => {
  try {
    const { apiKey, subdomain } = req.body;

    const client = await prisma.client.findUnique({
      where: { userId: req.user.userId },
    });
    if (!client) return res.status(404).json({ error: "Client not found" });

    await prisma.teamleaderConfig.upsert({
      where: { clientId: client.id },
      create: { clientId: client.id, apiKey, subdomain, isActive: true },
      update: { apiKey, subdomain, isActive: true, updatedAt: new Date() },
    });

    res.json({ message: "Teamleader configuration saved successfully" });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Could not save configuration" });
  }
});

// CRM synchronisatie starten
app.post("/api/client/teamleader/sync", authenticateToken, async (req, res) => {
  try {
    const client = await prisma.client.findUnique({
      where: { userId: req.user.userId },
      include: { teamleaderConfig: true },
    });

    if (!client || !client.teamleaderConfig?.isActive) {
      return res.status(400).json({ error: "Teamleader not configured" });
    }

    // TODO: Hier koppelen we straks de echte Teamleader API
    await prisma.client.update({
      where: { id: client.id },
      data: { lastSyncAt: new Date() },
    });

    res.json({ message: "Sync completed (mock)" });
  } catch (error) {
    console.error(error);
    res.status(500).json({ error: "Could not run sync" });
  }
});

// ============ SERVER START ============
app.listen(PORT, () => {
  console.log(`🚀 Server running on port ${PORT}`);
  console.log(`📊 Admin API: http://localhost:${PORT}/api/admin`);
  console.log(`👤 Client API: http://localhost:${PORT}/api/client`);
});
