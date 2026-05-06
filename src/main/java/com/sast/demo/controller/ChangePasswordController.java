package com.sast.demo.controller;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.*;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.ui.Model;

import javax.sql.DataSource;
import java.sql.*;

@Controller
public class ChangePasswordController {

    @Autowired
    private DataSource dataSource;

    BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    // 🔹 Show page
    @GetMapping("/change-password")
    public String showChangePasswordPage(HttpServletRequest request) {

        HttpSession session = request.getSession(false);

        if (session == null || session.getAttribute("loggedInUser") == null) {
            return "redirect:/login";
        }

        return "change-password";
    }

    // 🔹 Handle form
    @PostMapping("/change-password")
    public String changePassword(@RequestParam String currentPassword,
                                 @RequestParam String newPassword,
                                 @RequestParam String confirmPassword,
                                 HttpServletRequest request,
                                 Model model,
                                 RedirectAttributes redirectAttributes) {

        try {
            HttpSession session = request.getSession(false);

            if (session == null || session.getAttribute("loggedInUser") == null) {
                return "redirect:/login";
            }

            String username = (String) session.getAttribute("loggedInUser");

            try (Connection conn = dataSource.getConnection()) {

                // 🔍 Get stored password
                String sql = "SELECT password FROM users WHERE username = ?";
                PreparedStatement stmt = conn.prepareStatement(sql);
                stmt.setString(1, username);

                ResultSet rs = stmt.executeQuery();

                if (!rs.next()) {
                    model.addAttribute("error", "User not found");
                    return "change-password";
                }

                String storedHash = rs.getString("password");

                // Validate current password
                if (!passwordEncoder.matches(currentPassword, storedHash)) {
                    model.addAttribute("error", "Current password is incorrect");
                    return "change-password";
                }

                // Validate new password rules
                String regex = "^(?=.*[A-Z])(?=.*[^a-zA-Z0-9]).{6,}$";

                if (!newPassword.matches(regex)) {
                    model.addAttribute("error",
                            "New password must be at least 6 characters, include one uppercase letter and one special character");
                    return "change-password";
                }

                // Confirm password match
                if (!newPassword.equals(confirmPassword)) {
                    model.addAttribute("error", "New passwords do not match");
                    return "change-password";
                }

                // 🔐 Hash new password
                String newHashed = passwordEncoder.encode(newPassword);

                // ✅ Update DB
                String updateSql = "UPDATE users SET password = ? WHERE username = ?";
                PreparedStatement updateStmt = conn.prepareStatement(updateSql);
                updateStmt.setString(1, newHashed);
                updateStmt.setString(2, username);

                updateStmt.executeUpdate();

// Invalidate session
                session.invalidate();

// Add success message
                redirectAttributes.addFlashAttribute("success",
                        "Password updated successfully. Please login again.");

// 🔁 Redirect to login
                return "redirect:/login";
            }

        } catch (Exception e) {
            e.printStackTrace();
            model.addAttribute("error", "Something went wrong");
            return "change-password";
        }
    }
}
