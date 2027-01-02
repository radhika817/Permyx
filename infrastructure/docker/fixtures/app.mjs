import { randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import express from "express";
import mongoose from "mongoose";

const PORT = Number(process.env.PORT || 3000);
const MONGODB_URI =
  process.env.MONGODB_URI || "mongodb://fixture-db:27017/permyx_fixture";
const FIXTURE_SPEC = process.env.PERMYX_FIXTURE || "01-project-read-missing-owner:vulnerable";

const [pairId, rawVariant] = FIXTURE_SPEC.split(":");
const variant = rawVariant === "secure" ? "secure" : "vulnerable";

function hashPassword(password, salt = randomBytes(16).toString("hex")) {
  const derived = scryptSync(String(password), salt, 32).toString("hex");
  return `${salt}:${derived}`;
}

function verifyPassword(password, stored) {
  const [salt, expectedHex] = String(stored).split(":");
  if (!salt || !expectedHex) return false;
  const actual = scryptSync(String(password), salt, 32);
  const expected = Buffer.from(expectedHex, "hex");
  return actual.length === expected.length && timingSafeEqual(actual, expected);
}

const userSchema = new mongoose.Schema(
  {
    email: { type: String, required: true, unique: true },
    passwordHash: { type: String, required: true },
    name: { type: String },
    role: { type: String, default: "member" },
  },
  { timestamps: true },
);

const sessionSchema = new mongoose.Schema(
  {
    token: { type: String, required: true, unique: true, index: true },
    userId: { type: String, required: true },
  },
  { timestamps: true },
);

const resourceSchema = new mongoose.Schema(
  {
    ownerId: { type: String },
    authorId: { type: String },
    title: { type: String },
    content: { type: String },
    canaryTag: { type: String },
    isLocked: { type: Boolean, default: false },
    amount: { type: Number },
    meta: { type: mongoose.Schema.Types.Mixed },
  },
  { strict: false, timestamps: true },
);

const User = mongoose.model("User", userSchema);
const Session = mongoose.model("Session", sessionSchema);

const Project = mongoose.model("Project", resourceSchema, "projects");
const Note = mongoose.model("Note", resourceSchema, "notes");
const Invoice = mongoose.model("Invoice", resourceSchema, "invoices");
const Task = mongoose.model("Task", resourceSchema, "tasks");
const DocumentModel = mongoose.model("Document", resourceSchema, "documents");
const Comment = mongoose.model("Comment", resourceSchema, "comments");

const ROUTE_MAP = {
  "/api/projects": { model: Project, ownerField: "ownerId" },
  "/api/notes": { model: Note, ownerField: "ownerId" },
  "/api/invoices": { model: Invoice, ownerField: "ownerId" },
  "/api/tasks": { model: Task, ownerField: "ownerId" },
  "/api/documents": { model: DocumentModel, ownerField: "ownerId" },
  "/api/comments": { model: Comment, ownerField: "authorId" },
};

const NOTE_ALLOWED_UPDATE_FIELDS = new Set(["title", "content", "canaryTag"]);

const app = express();
app.use(express.json({ limit: "1mb" }));

app.get("/api/health", (_req, res) => {
  const dbReady = mongoose.connection.readyState === 1;
  if (!dbReady) {
    res.status(503).json({ status: "connecting" });
    return;
  }
  res.status(200).json({ status: "ok", pairId, variant });
});

app.post("/api/auth/register", async (req, res) => {
  const { email, password, name, role } = req.body ?? {};
  if (typeof email !== "string" || typeof password !== "string" || !email || !password) {
    res.status(400).json({ error: "Email and password required" });
    return;
  }
  try {
    const existing = await User.findOne({ email }).lean();
    if (existing) {
      res.status(409).json({ error: "User already exists" });
      return;
    }
    const created = await User.create({
      email,
      passwordHash: hashPassword(password),
      name: typeof name === "string" ? name : undefined,
      role: typeof role === "string" ? role : "member",
    });
    res.status(201).json({ userId: String(created._id) });
  } catch (err) {
    if (err && typeof err === "object" && err.code === 11000) {
      res.status(409).json({ error: "User already exists" });
      return;
    }
    res.status(500).json({ error: "Registration failed" });
  }
});

app.post("/api/auth/login", async (req, res) => {
  const { email, password } = req.body ?? {};
  if (typeof email !== "string" || typeof password !== "string") {
    res.status(400).json({ error: "Email and password required" });
    return;
  }
  const user = await User.findOne({ email }).lean();
  if (!user || !verifyPassword(password, user.passwordHash)) {
    res.status(401).json({ error: "Invalid credentials" });
    return;
  }
  const token = randomBytes(24).toString("hex");
  await Session.create({ token, userId: String(user._id) });
  res.status(200).json({ token });
});

async function requireAuth(req, res, next) {
  const authHeader = req.headers.authorization;
  const bearer =
    typeof authHeader === "string" && authHeader.startsWith("Bearer ")
      ? authHeader.slice(7)
      : undefined;
  if (!bearer) {
    res.status(401).json({ error: "Unauthorized" });
    return;
  }
  const session = await Session.findOne({ token: bearer }).lean();
  if (!session) {
    res.status(401).json({ error: "Unauthorized" });
    return;
  }
  req.currentUserId = session.userId;
  next();
}

for (const [prefix, { model, ownerField }] of Object.entries(ROUTE_MAP)) {
  app.post(prefix, requireAuth, async (req, res) => {
    const body =
      req.body && typeof req.body === "object" && !Array.isArray(req.body)
        ? { ...req.body }
        : {};
    delete body._id;
    const doc = await model.create({
      ...body,
      [ownerField]: req.currentUserId,
      isLocked: false,
    });
    res.status(201).json(doc.toObject());
  });

  app.get(`${prefix}/:id`, requireAuth, async (req, res) => {
    const { id } = req.params;
    if (!mongoose.Types.ObjectId.isValid(id)) {
      res.status(404).json({ error: "Not found" });
      return;
    }
    const existing = await model.findById(id).lean();
    if (!existing) {
      res.status(404).json({ error: "Not found" });
      return;
    }
    const isOwner = String(existing[ownerField]) === req.currentUserId;

    if (pairId === "04-note-read-query-owner-spoof") {
      if (variant === "vulnerable") {
        const claimedOwner =
          typeof req.query.ownerId === "string" ? req.query.ownerId : undefined;
        if (claimedOwner && claimedOwner !== String(existing[ownerField])) {
          res.status(403).json({ error: "Forbidden" });
          return;
        }
        res.status(200).json(existing);
        return;
      }
      if (!isOwner) {
        res.status(403).json({ error: "Forbidden" });
        return;
      }
      res.status(200).json(existing);
      return;
    }

    if (variant === "secure" && !isOwner) {
      res.status(403).json({ error: "Forbidden" });
      return;
    }
    res.status(200).json(existing);
  });

  const handleUpdate = async (req, res) => {
    const { id } = req.params;
    if (!mongoose.Types.ObjectId.isValid(id)) {
      res.status(404).json({ error: "Not found" });
      return;
    }
    const existing = await model.findById(id);
    if (!existing) {
      res.status(404).json({ error: "Not found" });
      return;
    }
    const isOwner = String(existing.get(ownerField)) === req.currentUserId;
    const body =
      req.body && typeof req.body === "object" && !Array.isArray(req.body)
        ? { ...req.body }
        : {};
    delete body._id;

    if (pairId === "05-note-update-mass-assignment") {
      if (variant === "vulnerable") {
        Object.assign(existing, body);
        await existing.save();
        res.status(200).json(existing.toObject());
        return;
      }
      if (!isOwner) {
        res.status(403).json({ error: "Forbidden" });
        return;
      }
      for (const [k, v] of Object.entries(body)) {
        if (NOTE_ALLOWED_UPDATE_FIELDS.has(k)) {
          existing.set(k, v);
        }
      }
      await existing.save();
      res.status(200).json(existing.toObject());
      return;
    }

    if (variant === "secure" && !isOwner) {
      res.status(403).json({ error: "Forbidden" });
      return;
    }
    delete body[ownerField];
    Object.assign(existing, body);
    await existing.save();
    res.status(200).json(existing.toObject());
  };

  app.put(`${prefix}/:id`, requireAuth, handleUpdate);
  app.patch(`${prefix}/:id`, requireAuth, handleUpdate);

  app.delete(`${prefix}/:id`, requireAuth, async (req, res) => {
    const { id } = req.params;
    if (!mongoose.Types.ObjectId.isValid(id)) {
      res.status(404).json({ error: "Not found" });
      return;
    }
    const existing = await model.findById(id).lean();
    if (!existing) {
      res.status(404).json({ error: "Not found" });
      return;
    }
    const isOwner = String(existing[ownerField]) === req.currentUserId;
    if (variant === "secure" && !isOwner) {
      res.status(403).json({ error: "Forbidden" });
      return;
    }
    await model.deleteOne({ _id: existing._id });
    res.status(200).json({ deleted: true });
  });
}

async function start() {
  await mongoose.connect(MONGODB_URI, {
    serverSelectionTimeoutMS: 10_000,
  });
  const server = app.listen(PORT, "0.0.0.0", () => {
    process.stdout.write(
      `[permyx-fixture-api] listening on 0.0.0.0:${PORT} (${pairId}:${variant})\n`,
    );
  });

  const shutdown = async () => {
    server.close();
    await mongoose.disconnect();
    process.exit(0);
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

start().catch((err) => {
  process.stderr.write(`[permyx-fixture-api] startup failed: ${String(err)}\n`);
  process.exit(1);
});

