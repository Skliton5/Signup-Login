package in.liton.controller;

import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import in.liton.dto.ForgotPasswordRequest;
import in.liton.dto.ResetPasswordRequest;
import in.liton.service.UserService;
import jakarta.validation.Valid;

@CrossOrigin(origins = {"http://localhost:3000", "http://localhost:5173"})
@RestController
@RequestMapping("/api")
public class PasswordResetController {

    private final UserService userService;

    public PasswordResetController(UserService userService) {
        this.userService = userService;
    }

    @PostMapping("/forgot-password")
    public ResponseEntity<?> forgotPassword(@Valid @RequestBody ForgotPasswordRequest req) {
        return userService.sendResetOtp(req.getEmail());
    }

    @PostMapping("/reset-password")
    public ResponseEntity<?> resetPassword(@Valid @RequestBody ResetPasswordRequest req) {
        return userService.resetPassword(req);
    }
}