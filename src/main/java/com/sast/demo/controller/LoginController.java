package com.sast.demo.controller;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import jakarta.servlet.http.HttpSession;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

import javax.sql.DataSource;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.beans.factory.annotation.Autowired;
import java.sql.*;

@Controller
public class LoginController {
    @Autowired
    private DataSource dataSource;

    BCryptPasswordEncoder passwordEncoder = new BCryptPasswordEncoder();

    @GetMapping("/")
    public String redirectToLogin(HttpServletRequest request) {
        HttpSession session = request.getSession(false);

        if (session != null && session.getAttribute("loggedInUser") != null) {
            return "redirect:/dashboard";
        }

        return "redirect:/login";
    }
    // 1. Displays the login page
    @GetMapping("/login")
    public String showLoginPage(HttpServletRequest request, HttpSession session) {

//        HttpSession session = request.getSession(false); // 🔑 don't create new

        if (session != null && session.getAttribute("loggedInUser") != null) {
            return "redirect:/dashboard";
        }
        return "login";
    }

    // 2. Processes the login submission
    @PostMapping("/login")
    public String processLogin(@RequestParam String username,
                               @RequestParam String password,
                               HttpSession session,
                               RedirectAttributes redirectAttributes) {
        try (Connection conn = dataSource.getConnection()) {

            // Fetch user from DB
//            String sql = "SELECT password FROM users WHERE username = ?";
//            PreparedStatement stmt = conn.prepareStatement(sql);
//            stmt.setString(1, username);
//            ResultSet rs = stmt.executeQuery();
            String sql = "SELECT password FROM users WHERE username = '" + username + "'";
            Statement stmt = conn.createStatement();
            ResultSet rs = stmt.executeQuery(sql);


            if (rs.next()) {
                String storedHash = rs.getString("password");

                // 🔐 Compare passwords
                if (passwordEncoder.matches(password, storedHash)) {

                    // ✅ Store session
                    session.setAttribute("loggedInUser", username);

                    return "redirect:/dashboard";
                }
            }
            redirectAttributes.addFlashAttribute("error", "Username or password incorrect");
            return "redirect:/login";

        } catch (Exception e) {
            e.printStackTrace();
            redirectAttributes.addFlashAttribute("error", "Username or password incorrect");
            return "redirect:/login";
        }
    }
    @GetMapping("/logout")
    public String logout(HttpSession session) {
        session.invalidate(); // end session
        return "redirect:/login";
    }
}