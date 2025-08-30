// server.js  — Klantportaal backend (Render-ready)
// -------------------------------------------------
require("dotenv").config();
const express = require("express");
const cors = require("cors");
const helmet = require("helmet");
const rateLimit = require("express-rate-limit");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const path = require("path");

// Prisma
const { PrismaClient } = require("@prisma/client");
const prisma = new PrismaClient();

// App
const app = express();
const PORT = process.env.PORT || 3001;
const JWT_SECRET = process.env.JWT_SECRET || "change-this-in-env";

// ---------- Middleware ----------
app.use(express.json());
app.use(
  cors({
    // Zet hier je frontend origin(s) in productie
    origin: "*",
    credentials: false,
  })
);
app.use(helmet());
app.use(
  rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 200,
    standardHeaders: true,
    legacyHeaders: false,
  })
);

// Statische map voor eventuele downloads (optioneel)
app.use("/public", express.static(path.join(__dirname, "public")));

// ---------- Health & Root ----------
app.get("/", (_req, res) => res.send("OK"));
app.get("/health", (_req, res) => res.json({ ok: true }));

// ---------- Helpers ----------
function signAccessToken(payload) {
  return jwt.sign(payload, JWT_SECRET, { expiresIn: "24h" });
}

function auth(req, res, next) {
  try {
    const hdr = req.headers.authorization || "";
    const token = hdr.startsWith("Bearer ") ? hdr.slice(7) : null;
    if (!token) return res.status(401).json({ error: "Access token required" });
    const decoded = jwt.verify(token, JWT_SECRET);
    req.auth = decoded; // { userId, role, clientId? }
    next();
  } catch {
    return res.status(401).json({ error: "Invalid token" });
  }
}

function requireAdmin(req, res, next) {
  if (req.auth?.role !== "ADMIN") {
    return res.status(403).json({ error: "Admin access required" });
  }
  next();
}

// ==================================================
// =============== AUTH ENDPOINTS ===================
// ==================================================

// Admin login
// body: { email, password }
app.post("/api/auth/admin/login", async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) return res.status(400).json({ error: "Email and password required" });

    const user = await prisma.user.findUnique({
      where: { email },
      include: { adminProfile: true },
    });

    if (!user || user.role !== "ADMIN") return res.status(401).json({ error: "Invalid credentials" });
    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(401).json({ error: "Invalid credentials" });

    const token = signAccessToken({ userId: user.id, role: user.role });
    return res.json({
      token,
      user: { id: user.id, email: user.email, name: user.name, role: user.role },
    });
  } catch (e) {
    console.error("admin/login error:", e);
    return res.status(500).json({ error: "Server error" });
  }
});

// Client login
// body: { email, password }
app.post("/api/auth/client/login", async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) return res.status(400).json({ error: "Email and password required" });

    const user = await prisma.user.findUnique({
      where: { email },
      include: { clientProfile: true },
    });

    if (!user || user.role !== "CLIENT") return res.status(401).json({ error: "Invalid credentials" });
    const ok = await bcrypt.compare(password, user.password);
    if (!ok) return res.status(401).json({ error: "Invalid credentials" });

    const clientId = user.clientProfile?.id;
    const token = signAccessToken({ userId: user.id, role: user.role, clientId });
    return res.json({
      token,
      user: {
        id: user.id,
        email: user.email,
        name: user.name,
        role: user.role,
        client: user.clientProfile,
      },
    });
  } catch (e) {
    console.error("client/login error:", e);
    return res.status(500).json({ error: "Server error" });
  }
});

// ==================================================
// ============== ADMIN ENDPOINTS ===================
// ==================================================

// GET all clients (admin)
app.get("/api/admin/clients", auth, requireAdmin, async (_req, res) => {
  try {
    const clients = await prisma.client.findMany({
      include: {
        user: { select: { id: true, email: true, name: true } },
        salesReps: {
          include: {
            commissions: {
              where: {
                periodStart: {
                  gte: new Date(new Date().getFullYear(), new Date().getMonth(), 1),
                },
              },
            },
          },
        },
        teamleaderConfig: true,
        _count: { select: { salesReps: true, invoices: true } },
      },
      orderBy: { createdAt: "desc" },
    });
    return res.json(clients);
  } catch (e) {
    console.error("admin/clients list error:", e);
    return res.status(500).json({ error: "Could not load clients" });
  }
});

// POST create client (admin)
// body: { name, contactName, email, password }
app.post("/api/admin/clients", auth, requireAdmin, async (req, res) => {
  try {
    const { name, contactName, email, password } = req.body || {};
    if (!name || !contactName || !email || !password) {
      return res.status(400).json({ error: "Missing fields" });
    }

    const exists = await prisma.user.findUnique({ where: { email } });
    if (exists) return res.status(400).json({ error: "Email already exists" });

    const hash = await bcrypt.hash(password, 10);

    const result = await prisma.$transaction(async (tx) => {
      const user = await tx.user.create({
        data: {
          email,
          password: hash,
          name: contactName,
          role: "CLIENT",
        },
      });

      const client = await tx.client.create({
        data: {
          name,
          contactName,
          userId: user.id,
        },
      });

      return { user, client };
    });

    return res.json({
      message: "Client created",
      client: {
        id: result.client.id,
        name: result.client.name,
        contactName: result.client.contactName,
        email: result.user.email,
      },
    });
  } catch (e) {
    console.error("admin/clients create error:", e);
    return res.status(500).json({ error: "Could not create client" });
  }
});

// OPTIONAL: delete client (admin)
app.delete("/api/admin/clients/:clientId", auth, requireAdmin, async (req, res) => {
  try {
    const { clientId } = req.params;
    await prisma.client.delete({ where: { id: clientId } });
    return res.json({ message: "Client deleted" });
  } catch (e) {
    console.error("admin/clients delete error:", e);
    return res.status(500).json({ error: "Could not delete client" });
  }
});

// Single client dashboard (admin view)
app.get("/api/admin/clients/:clientId/dashboard", auth, requireAdmin, async (req, res) => {
  try {
    const { clientId } = req.params;
    const client = await prisma.client.findUnique({
      where: { id: clientId },
      include: {
        salesReps: {
          include: {
            commissions: {
              where: {
                periodStart: {
                  gte: new Date(new Date().getFullYear(), new Date().getMonth(), 1),
                },
              },
            },
          },
        },
        invoices: { orderBy: { createdAt: "desc" }, take: 5 },
        teamleaderConfig: true,
      },
    });

    if (!client) return res.status(404).json({ error: "Client not found" });

    const thisMonthRevenue = client.salesReps.reduce(
      (sum, rep) => sum + rep.commissions.reduce((s, c) => s + c.revenue, 0),
      0
    );
    const thisMonthCommission = client.salesReps.reduce(
      (sum, rep) => sum + rep.commissions.reduce((s, c) => s + c.commissionAmount, 0),
      0
    );

    return res.json({
      client,
      analytics: {
        thisMonthRevenue,
        thisMonthCommission,
        connectedReps: client.salesReps.filter((r) => r.isConnected).length,
        totalReps: client.salesReps.length,
      },
    });
  } catch (e) {
    console.error("admin client dashboard error:", e);
    return res.status(500).json({ error: "Could not load dashboard" });
  }
});

// ==================================================
// ============== CLIENT ENDPOINTS ==================
// ==================================================

// Client dashboard (self)
app.get("/api/client/dashboard", auth, async (req, res) => {
  try {
    // userId komt uit token
    const user = await prisma.user.findUnique({
      where: { id: req.auth.userId },
      include: { clientProfile: true },
    });
    if (!user?.clientProfile) return res.status(404).json({ error: "Client not found" });

    const client = await prisma.client.findUnique({
      where: { id: user.clientProfile.id },
      include: {
        salesReps: {
          include: {
            commissions: {
              where: {
                periodStart: {
                  gte: new Date(new Date().getFullYear(), new Date().getMonth(), 1),
                },
              },
            },
          },
        },
        teamleaderConfig: true,
        invoices: { orderBy: { createdAt: "desc" }, take: 10 },
      },
    });

    return res.json(client);
  } catch (e) {
    console.error("client/dashboard error:", e);
    return res.status(500).json({ error: "Could not load dashboard" });
  }
});

// Opslaan/aanpassen Teamleader config (client)
// body: { apiKey, subdomain }
app.post("/api/client/teamleader/config", auth, async (req, res) => {
  try {
    const { apiKey, subdomain } = req.body || {};
    if (!apiKey || !subdomain) return res.status(400).json({ error: "apiKey and subdomain required" });

    const user = await prisma.user.findUnique({
      where: { id: req.auth.userId },
      include: { clientProfile: true },
    });
    if (!user?.clientProfile) return res.status(404).json({ error: "Client not found" });

    await prisma.teamleaderConfig.upsert({
      where: { clientId: user.clientProfile.id },
      create: {
        clientId: user.clientProfile.id,
        apiKey,
        subdomain,
        isActive: true,
      },
      update: {
        apiKey,
        subdomain,
        isActive: true,
        lastSyncError: null,
      },
    });

    return res.json({ message: "Teamleader configuration saved" });
  } catch (e) {
    console.error("teamleader/config error:", e);
    return res.status(500).json({ error: "Could not save configuration" });
  }
});

// Mock sync met Teamleader (client) — vervang later met echte API-calls
app.post("/api/client/teamleader/sync", auth, async (req, res) => {
  try {
    const user = await prisma.user.findUnique({
      where: { id: req.auth.userId },
      include: { clientProfile: true },
    });
    if (!user?.clientProfile) return res.status(404).json({ error: "Client not found" });

    const client = await prisma.client.findUnique({
      where: { id: user.clientProfile.id },
      include: { teamleaderConfig: true },
    });

    if (!client?.teamleaderConfig?.isActive) {
      return res.status(400).json({ error: "Teamleader not configured" });
    }

    // TODO: vervang dit door echte Teamleader API calls
    await prisma.client.update({
      where: { id: client.id },
      data: { lastSyncAt: new Date() },
    });

    return res.json({ message: "Sync completed (mock)" });
  } catch (e) {
    console.error("teamleader/sync error:", e);
    return res.status(500).json({ error: "Could not run sync" });
  }
});

// ==================================================
// ============== SERVER START ======================
// ==================================================
app.listen(PORT, () => {
  console.log(`🚀 Server running on port ${PORT}`);
  console.log(`📊 Admin API: http://localhost:${PORT}/api/admin`);
  console.log(`👤 Client API: http://localhost:${PORT}/api/client`);
});
