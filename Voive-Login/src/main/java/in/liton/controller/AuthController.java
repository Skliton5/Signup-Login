package in.liton.controller;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Random;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.*;

import in.liton.dto.LoginRequest;
import in.liton.entity.User;
import in.liton.enums.AccountStatus;
import in.liton.repository.UserRepository;
import in.liton.security.JwtUtil;
import in.liton.service.EmailService;
import jakarta.validation.Valid;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "http://localhost:5173", allowCredentials = "true")
public class AuthController {

    private static final Logger log = LoggerFactory.getLogger(AuthController.class);

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtUtil jwtUtil;
    private final EmailService emailService;

    public AuthController(UserRepository userRepository,
                          PasswordEncoder passwordEncoder,
                          JwtUtil jwtUtil,
                          EmailService emailService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtUtil = jwtUtil;
        this.emailService = emailService;
    }

    @PostMapping("/login")
    public ResponseEntity<?> login(@Valid @RequestBody LoginRequest request) {
        try {
            String email = request.getEmail() == null ? "" : request.getEmail().trim().toLowerCase();
            String password = request.getPassword() == null ? "" : request.getPassword();

            if (email.isBlank() || password.isBlank()) {
                return ResponseEntity.badRequest().body(Map.of(
                        "status", "error",
                        "message", "Email and password are required"
                ));
            }

            Optional<User> maybeUser = userRepository.findByEmail(email);
            if (maybeUser.isEmpty()) {
                return ResponseEntity.status(401).body(Map.of(
                        "status", "error",
                        "message", "Invalid credentials"
                ));
            }

            User user = maybeUser.get();

            if (user.getStatus() == AccountStatus.PENDING) {
                return ResponseEntity.status(403).body(Map.of(
                        "status", "error",
                        "message", "Account not verified. Please verify OTP."
                ));
            }

            String storedHash = user.getPassword();
            if (storedHash == null || storedHash.isBlank()) {
                log.error("User {} has no password hash", email);
                return ResponseEntity.status(500).body(Map.of(
                        "status", "error",
                        "message", "Account not properly configured"
                ));
            }

            boolean matches = passwordEncoder.matches(password, storedHash);
            if (!matches) {
                return ResponseEntity.status(401).body(Map.of(
                        "status", "error",
                        "message", "Invalid credentials"
                ));
            }

            String token = jwtUtil.generateToken(email, "LOCAL");

            Map<String, Object> resp = new LinkedHashMap<>();
            resp.put("status", "success");
            resp.put("message", "Login successful");
            resp.put("token", token);
            resp.put("userId", user.getId());
            resp.put("firstName", user.getFirstName());
            resp.put("email", user.getEmail());

            try {
                long expiresInMs = jwtUtil.getExpirationMs();
                resp.put("expiresInMs", expiresInMs);
            } catch (Throwable t) {
                log.debug("JwtUtil.getExpirationMs() not available or failed: {}", t.getMessage());
            }

            return ResponseEntity.ok(resp);

        } catch (Exception ex) {
            log.error("Error during login", ex);
            return ResponseEntity.internalServerError().body(Map.of(
                    "status", "error",
                    "message", "Server error"
            ));
        }
    }

    @PostMapping("/verifyOtp")
    public ResponseEntity<?> verifyOtp(@RequestBody Map<String, String> request) {
        try {
            String email = request.get("email") == null ? "" : request.get("email").trim().toLowerCase();
            String otp = request.get("otp") == null ? "" : request.get("otp").trim();

            if (email.isBlank() || otp.isBlank()) {
                return ResponseEntity.badRequest().body(Map.of(
                        "status", "error",
                        "message", "Email and OTP are required"
                ));
            }

            Optional<User> maybeUser = userRepository.findByEmail(email);
            if (maybeUser.isEmpty()) {
                return ResponseEntity.badRequest().body(Map.of(
                        "status", "error",
                        "message", "User not found"
                ));
            }

            User user = maybeUser.get();

            if (user.getOtp() == null || user.getOtp().isBlank()) {
                return ResponseEntity.badRequest().body(Map.of(
                        "status", "error",
                        "message", "No OTP found. Please request a new OTP."
                ));
            }

            if (!otp.equals(user.getOtp())) {
                return ResponseEntity.badRequest().body(Map.of(
                        "status", "error",
                        "message", "Invalid OTP"
                ));
            }

            if (user.getOtpExpiry() == null || user.getOtpExpiry().isBefore(LocalDateTime.now())) {
                return ResponseEntity.badRequest().body(Map.of(
                        "status", "error",
                        "message", "OTP has expired. Please resend OTP."
                ));
            }

            user.setStatus(AccountStatus.ACTIVE);
            user.setOtp(null);
            user.setOtpExpiry(null);
            userRepository.save(user);

            log.info("Account verified successfully for {}", email);

            return ResponseEntity.ok(Map.of(
                    "status", "success",
                    "message", "Account verified successfully"
            ));

        } catch (Exception ex) {
            log.error("Error during OTP verification", ex);
            return ResponseEntity.internalServerError().body(Map.of(
                    "status", "error",
                    "message", "Something went wrong on server"
            ));
        }
    }

    @PostMapping("/resendOtp")
    public ResponseEntity<?> resendOtp(@RequestBody Map<String, String> request) {
        try {
            String email = request.get("email") == null ? "" : request.get("email").trim().toLowerCase();

            if (email.isBlank()) {
                return ResponseEntity.badRequest().body(Map.of(
                        "status", "error",
                        "message", "Email is required"
                ));
            }

            log.info("Resend OTP requested for email: {}", email);

            Optional<User> maybeUser = userRepository.findByEmail(email);
            if (maybeUser.isEmpty()) {
                return ResponseEntity.badRequest().body(Map.of(
                        "status", "error",
                        "message", "User not found"
                ));
            }

            User user = maybeUser.get();

            if (user.getStatus() == AccountStatus.ACTIVE) {
                return ResponseEntity.badRequest().body(Map.of(
                        "status", "error",
                        "message", "Account is already verified. Please login."
                ));
            }

            String otp = String.format("%06d", new Random().nextInt(1000000));
            user.setOtp(otp);
            user.setOtpExpiry(LocalDateTime.now().plusMinutes(10));
            userRepository.save(user);

            log.info("New OTP generated for {}", user.getEmail());

            emailService.sendOtpEmail(user.getEmail(), otp);

            log.info("Resend OTP email sent successfully to {}", user.getEmail());

            return ResponseEntity.ok(Map.of(
                    "status", "success",
                    "message", "OTP resent successfully"
            ));

        } catch (Exception ex) {
            log.error("Error during resend OTP", ex);
            return ResponseEntity.internalServerError().body(Map.of(
                    "status", "error",
                    "message", "Something went wrong on server"
            ));
        }
    }
}