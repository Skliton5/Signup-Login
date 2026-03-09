package in.liton.controller;

import java.util.Map;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import in.liton.dto.RegisterRequest;
import in.liton.service.UserService;
import in.liton.service.EmailService;
import jakarta.validation.Valid;

@RestController
@RequestMapping("/api")
@CrossOrigin(origins = "http://localhost:5173", allowCredentials = "true")
public class RegistrationController {

    private final UserService userService;
    private final EmailService emailService;

    public RegistrationController(UserService userService,
                                  EmailService emailService) {
        this.userService = userService;
        this.emailService = emailService;
    }

    // ---------------- REGISTER ----------------
    @PostMapping("/register")
    public ResponseEntity<?> registerUser(@Valid @RequestBody RegisterRequest request) {
        try {
            return userService.registerUser(request);
        } catch (Exception ex) {
            ex.printStackTrace();
            return ResponseEntity.internalServerError().body(
                Map.of(
                    "status", "error",
                    "message", "Server error: " + ex.getMessage()
                )
            );
        }
    }

    // ---------------- TEST MAIL ----------------
    @GetMapping("/test-mail")
    public ResponseEntity<?> testMail() {
        try {
            emailService.sendOtpEmail("anotheremail@gmail.com", "123456");

            return ResponseEntity.ok(
                Map.of(
                    "status", "success",
                    "message", "Mail Sent Successfully"
                )
            );
        } catch (Exception ex) {
            ex.printStackTrace();
            return ResponseEntity.internalServerError().body(
                Map.of(
                    "status", "error",
                    "message", "Mail send failed: " + ex.getMessage()
                )
            );
        }
    }
}