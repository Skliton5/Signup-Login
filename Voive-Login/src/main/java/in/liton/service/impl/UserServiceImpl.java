package in.liton.service.impl;

import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.Map;
import java.util.Optional;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import in.liton.dto.RegisterRequest;
import in.liton.dto.ResetPasswordRequest;
import in.liton.entity.User;
import in.liton.enums.AccountStatus;
import in.liton.repository.UserRepository;
import in.liton.service.EmailService;
import in.liton.service.UserService;

@Service
public class UserServiceImpl implements UserService {

    private static final Logger log = LoggerFactory.getLogger(UserServiceImpl.class);

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;
    private final EmailService emailService;
    private final SecureRandom secureRandom = new SecureRandom();

    public UserServiceImpl(UserRepository userRepository,
                           PasswordEncoder passwordEncoder,
                           EmailService emailService) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
        this.emailService = emailService;
    }

    @Override
    @Transactional
    public ResponseEntity<?> registerUser(RegisterRequest request) {
        try {
            if (request == null) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Request body is required")
                );
            }

            if (request.getPassword() == null || request.getConfirmPassword() == null) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Password and confirm password are required")
                );
            }

            if (!request.getPassword().equals(request.getConfirmPassword())) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Password and confirm password do not match")
                );
            }

            String email = request.getEmail() == null ? null : request.getEmail().trim().toLowerCase();
            if (email == null || email.isBlank()) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Email is required")
                );
            }

            String countryCode = request.getCountryCode() == null ? null : request.getCountryCode().trim();
            String phone = request.getPhone() == null ? null : request.getPhone().trim();

            if (countryCode == null || countryCode.isBlank()) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Country code is required")
                );
            }

            if (!countryCode.matches("^\\+[1-9][0-9]{0,3}$")) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Invalid country code")
                );
            }

            if (phone == null || phone.isBlank()) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Phone number is required")
                );
            }

            if (!phone.matches("^[0-9]{10}$")) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Phone number must be exactly 10 digits")
                );
            }

            if (userRepository.existsByEmail(email)) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Email already registered")
                );
            }

            String fullPhone = countryCode + phone;

            User user = new User();
            user.setFirstName(request.getFirstName() != null ? request.getFirstName().trim() : null);
            user.setLastName(request.getLastName() != null ? request.getLastName().trim() : null);
            user.setEmail(email);
            user.setPhone(fullPhone);
            user.setCountry(request.getCountry());
            user.setStatus(AccountStatus.PENDING);

            user.setPassword(passwordEncoder.encode(request.getPassword()));

            String otp = generateOtp(6);
            user.setOtp(otp);
            user.setOtpExpiry(LocalDateTime.now().plus(10, ChronoUnit.MINUTES));

            userRepository.save(user);

            try {
                emailService.sendOtpEmail(email, otp);
            } catch (Exception e) {
                log.warn("Failed to send OTP email to {}: {}", email, e.getMessage());
            }

            return ResponseEntity.status(201).body(
                Map.of(
                    "status", "success",
                    "message", "User created. OTP sent to email.",
                    "email", email
                )
            );

        } catch (Exception ex) {
            log.error("Error in registerUser", ex);
            return ResponseEntity.internalServerError().body(
                Map.of("status", "error", "message", "Server error: " + ex.getMessage())
            );
        }
    }

    @Override
    @Transactional
    public ResponseEntity<?> verifyOtp(String email, String otp) {
        try {
            if (email == null || email.isBlank() || otp == null || otp.isBlank()) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Email and OTP are required")
                );
            }

            Optional<User> maybeUser = userRepository.findByEmail(email.trim().toLowerCase());
            if (maybeUser.isEmpty()) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "User not found")
                );
            }

            User user = maybeUser.get();

            String savedOtp = user.getOtp();
            LocalDateTime expiry = user.getOtpExpiry();

            if (savedOtp == null || expiry == null) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "No OTP present for this user")
                );
            }

            if (!savedOtp.equals(otp)) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Invalid OTP")
                );
            }

            if (expiry.isBefore(LocalDateTime.now())) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "OTP expired")
                );
            }

            user.setStatus(AccountStatus.ACTIVE);
            user.setOtp(null);
            user.setOtpExpiry(null);
            userRepository.save(user);

            return ResponseEntity.ok(
                Map.of("status", "success", "message", "Account verified successfully")
            );

        } catch (Exception ex) {
            log.error("Error in verifyOtp", ex);
            return ResponseEntity.internalServerError().body(
                Map.of("status", "error", "message", "Server error: " + ex.getMessage())
            );
        }
    }

    @Override
    @Transactional
    public ResponseEntity<?> sendResetOtp(String email) {
        try {
            if (email == null || email.isBlank()) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Email is required")
                );
            }

            Optional<User> maybeUser = userRepository.findByEmail(email.trim().toLowerCase());
            if (maybeUser.isEmpty()) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Email does not exist")
                );
            }

            User user = maybeUser.get();

            String otp = generateOtp(6);
            user.setOtp(otp);
            user.setOtpExpiry(LocalDateTime.now().plus(10, ChronoUnit.MINUTES));

            userRepository.save(user);

            try {
                emailService.sendOtpEmail(user.getEmail(), otp);
            } catch (Exception e) {
                log.warn("Failed to send reset OTP email to {}: {}", user.getEmail(), e.getMessage());
            }

            return ResponseEntity.ok(
                Map.of("status", "success", "message", "OTP sent to email")
            );

        } catch (Exception ex) {
            log.error("Error in sendResetOtp", ex);
            return ResponseEntity.internalServerError().body(
                Map.of("status", "error", "message", "Server error: " + ex.getMessage())
            );
        }
    }

    @Override
    @Transactional
    public ResponseEntity<?> resetPassword(ResetPasswordRequest req) {
        try {
            if (req == null || req.getEmail() == null || req.getOtp() == null
                    || req.getNewPassword() == null || req.getConfirmPassword() == null) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Missing required fields")
                );
            }

            String email = req.getEmail().trim().toLowerCase();

            Optional<User> maybeUser = userRepository.findByEmail(email);
            if (maybeUser.isEmpty()) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "User not found")
                );
            }

            User user = maybeUser.get();

            String savedOtp = user.getOtp();
            LocalDateTime expiry = user.getOtpExpiry();

            if (savedOtp == null || expiry == null) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "No OTP present for this user")
                );
            }

            if (!savedOtp.equals(req.getOtp())) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Invalid OTP")
                );
            }

            if (expiry.isBefore(LocalDateTime.now())) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "OTP expired")
                );
            }

            if (!req.getNewPassword().equals(req.getConfirmPassword())) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Passwords do not match")
                );
            }

            if (req.getNewPassword().length() < 6) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "Password must be at least 6 characters")
                );
            }

            if (user.getPassword() != null
                    && passwordEncoder.matches(req.getNewPassword(), user.getPassword())) {
                return ResponseEntity.badRequest().body(
                    Map.of("status", "error", "message", "New password must be different from old password")
                );
            }

            user.setPassword(passwordEncoder.encode(req.getNewPassword()));
            user.setOtp(null);
            user.setOtpExpiry(null);

            userRepository.save(user);

            return ResponseEntity.ok(
                Map.of("status", "success", "message", "Password updated successfully")
            );

        } catch (Exception ex) {
            log.error("Error in resetPassword", ex);
            return ResponseEntity.internalServerError().body(
                Map.of("status", "error", "message", "Server error: " + ex.getMessage())
            );
        }
    }

    private String generateOtp(int length) {
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            sb.append(secureRandom.nextInt(10));
        }
        return sb.toString();
    }
}