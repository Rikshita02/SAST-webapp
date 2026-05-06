package com.sast.demo.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.ui.Model;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import org.springframework.beans.factory.annotation.Autowired;
import javax.sql.DataSource;
import java.sql.*;

@Controller
public class RegisterController {

//    // Database details
//private String url = "jdbc:mysql://localhost:3306/sast";
//private String dbUser = "root";
//private String dbPass = "root";

    BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    @Autowired
    private DataSource dataSource;

    // 1. Displays the register page
    @GetMapping("/register")
    public String showRegisterPage() {
        return "register"; // Looks for register.html
    }

    // 2. Processes the login submission
    @PostMapping("/register")
    public String processRegistration(@RequestParam String username, @RequestParam String password, Model model) {

        try {
            // ❌ Username validation
            if (username.length() < 6) {
                model.addAttribute("error", "Username must be at least 6 characters long");
                return "register"; // ⬅ stay on same page
            }

            // ❌ Password validation
            String passwordRegex = "^(?=.*[A-Z])(?=.*[^a-zA-Z0-9]).{6,}$";

            if (!password.matches(passwordRegex)) {
                model.addAttribute("error",
                        "Password must be at least 6 characters, include one uppercase letter and one special character");
                return "register";
            }

            String hashedPassword = passwordEncoder.encode(password);

            try (Connection conn = dataSource.getConnection()) {

                String checkSql = "SELECT * FROM users WHERE username = ?";
                PreparedStatement checkStmt = conn.prepareStatement(checkSql);
                checkStmt.setString(1, username);

                ResultSet rs = checkStmt.executeQuery();

                if (rs.next()) {
                    model.addAttribute("error", "Username already exists");
                    return "register";
                }

                String insertSql = "INSERT INTO users (username, password) VALUES (?, ?)";
                PreparedStatement insertStmt = conn.prepareStatement(insertSql);
                insertStmt.setString(1, username);
                insertStmt.setString(2, hashedPassword);

                insertStmt.executeUpdate();
            }

            return "redirect:/login?success";

        } catch (Exception e) {
            e.printStackTrace();
            model.addAttribute("error", "Something went wrong");
            return "register";
        }
    }
}