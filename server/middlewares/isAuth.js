import jwt from "jsonwebtoken";
import { User } from "../models/User.js";

// Middleware to check if user is logged in
export const isAuth = async (req, res, next) => {
  try {
    const token = req.headers.token;

    if (!token) {
      return res.status(403).json({ message: "Please login first" });
    }

    if (!process.env.JWT_SECRET) {
      throw new Error("JWT_SECRET is not defined in environment");
    }

    const decodedData = jwt.verify(token, process.env.JWT_SECRET);
    req.user = await User.findById(decodedData._id);

    if (!req.user) {
      return res.status(404).json({ message: "User not found" });
    }

    next();
  } catch (error) {
    res.status(500).json({ message: error.message || "Authentication error" });
  }
};

// Admin check middleware
export const isAdmin = (req, res, next) => {
  try {
    if (req.user.role !== "admin") {
      return res.status(403).json({ message: "You are not admin" });
    }
    next();
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
};

// Instructor check middleware
export const isInstructor = (req, res, next) => {
  try {
    if (req.user.role !== "instructor") {
      return res.status(403).json({ message: "You are not instructor" });
    }
    next();
  } catch (error) {
    res.status(500).json({ message: error.message });
  }
};
