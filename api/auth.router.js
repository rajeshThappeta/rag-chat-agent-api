import express from "express";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { UserModel } from "../models/user.model.js";
import { requireAuth } from "../middlewares/auth.middleware.js";

export const authRouter = express.Router();

const cookieOptions = {
  httpOnly: true, // JavaScript in the browser cannot read this cookie
  sameSite: "lax",
  secure: process.env.NODE_ENV === "production",
  maxAge: 24 * 60 * 60 * 1000, // 1 day
};

// Register
authRouter.post("/register", async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password || password.length < 6) {
    return res.status(400).json({
      success: false,
      message: "name, email and a password of at least 6 characters are required",
    });
  }
  if (await UserModel.findOne({ email })) {
    return res.status(409).json({ success: false, message: "Email already registered" });
  }
  const user = await UserModel.create({
    name,
    email,
    password: await bcrypt.hash(password, 10),
  });
  res.status(201).json({ success: true, user: { id: user._id, name, email: user.email } });
});

// Login
authRouter.post("/login", async (req, res) => {
  const { email, password } = req.body;
  const user = await UserModel.findOne({ email: String(email).toLowerCase() });
  if (!user || !(await bcrypt.compare(String(password), user.password))) {
    return res.status(401).json({ success: false, message: "Invalid email or password" });
  }
  const token = jwt.sign({ id: user._id, email: user.email }, process.env.JWT_SECRET, {
    expiresIn: "1d",
  });
  res.cookie("token", token, cookieOptions);
  res.json({ success: true, user: { id: user._id, name: user.name, email: user.email } });
});

// Logout
authRouter.post("/logout", (req, res) => {
  res.clearCookie("token", { ...cookieOptions, maxAge: undefined });
  res.json({ success: true, message: "Logged out" });
});

// Current user (protected)
authRouter.get("/me", requireAuth, (req, res) => {
  res.json({ success: true, user: req.user });
});
