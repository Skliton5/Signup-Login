package in.liton.service;

import in.liton.dto.ResetPasswordRequest;

public interface ForgotPasswordService {
    String resetPassword(ResetPasswordRequest request);
}