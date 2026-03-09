package in.liton.security;

import java.io.IOException;
import java.util.Map;
import java.util.Optional;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.client.authentication.OAuth2AuthenticationToken;
import org.springframework.security.oauth2.core.user.OAuth2User;
import org.springframework.security.web.authentication.AuthenticationSuccessHandler;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriComponentsBuilder;

import in.liton.entity.User;
import in.liton.enums.AccountStatus;
import in.liton.enums.AuthProvider;
import in.liton.repository.UserRepository;
import in.liton.security.oauth2.OAuth2ModeController;

@Component
public class OAuth2LoginSuccessHandler implements AuthenticationSuccessHandler {

    private static final Logger log = LoggerFactory.getLogger(OAuth2LoginSuccessHandler.class);

    private final JwtUtil jwtUtil;
    private final UserRepository userRepository;

    @Value("${app.frontend.url}")
    private String frontendBaseUrl;

    public OAuth2LoginSuccessHandler(JwtUtil jwtUtil, UserRepository userRepository) {
        this.jwtUtil = jwtUtil;
        this.userRepository = userRepository;
    }

    @Override
    public void onAuthenticationSuccess(HttpServletRequest request,
                                        HttpServletResponse response,
                                        Authentication authentication)
            throws IOException, ServletException {

        if (!(authentication instanceof OAuth2AuthenticationToken oauthToken)) {
            safeRedirect(response, "oauthError=not_oauth2");
            return;
        }

        String providerName = oauthToken.getAuthorizedClientRegistrationId();
        AuthProvider provider;

        try {
            provider = AuthProvider.valueOf(providerName.toUpperCase());
        } catch (Exception e) {
            log.warn("Unsupported providerName={}", providerName, e);
            safeRedirect(response, "oauthError=unsupported_provider");
            return;
        }

        OAuth2User oauthUser = oauthToken.getPrincipal();
        Map<String, Object> attrs = oauthUser.getAttributes();

        String email = pickFirst(attrs, "email", "preferred_username", "upn");
        String name = pickFirst(attrs, "name", "given_name", "family_name", "preferred_username");
        String providerId = pickFirst(attrs, "sub", "oid", "id");
        String picture = pickFirst(attrs, "picture", "avatar_url");

        if (email == null || email.isBlank()) {
            safeRedirect(response, "oauthError=no_email");
            return;
        }

        email = email.trim().toLowerCase();

        String mode = "login";
        try {
            if (request.getSession(false) != null) {
                Object m = request.getSession(false)
                        .getAttribute(OAuth2ModeController.OAUTH_MODE_SESSION_KEY);
                if (m != null) {
                    mode = String.valueOf(m).toLowerCase();
                }
            }
        } catch (Exception ignored) {
        }

        log.info("OAuth success provider={} mode={} email={}", providerName, mode, email);
        log.info("frontendBaseUrl={}", frontendBaseUrl);

        User user;
        Optional<User> optionalUser = userRepository.findByEmail(email);

        // =======================
        // NEW USER
        // =======================
        if (optionalUser.isEmpty()) {

            if (!"signup".equals(mode)) {
                safeRedirect(response, "oauthError=signup_first");
                clearMode(request);
                return;
            }

            user = new User();
            user.setEmail(email);

            applyName(user, name);

            user.setProvider(provider);
            user.setProviderId(providerId);
            user.setProfilePicture(picture);
            user.setEmailVerified(true);
            user.setStatus(AccountStatus.ACTIVE);

            // optional defaults for fields required in entity
            if (user.getFirstName() == null || user.getFirstName().isBlank()) {
                user.setFirstName("User");
            }
            if (user.getLastName() == null) {
                user.setLastName("");
            }

            user = userRepository.save(user);
            log.info("Created OAuth user id={} email={} provider={}",
                    user.getId(), user.getEmail(), provider);
        }

        // =======================
        // EXISTING USER
        // =======================
        else {
            user = optionalUser.get();

            if (user.getProvider() == null) {
                safeRedirect(response, "oauthError=provider_missing");
                clearMode(request);
                return;
            }

            if (user.getProvider() == AuthProvider.LOCAL) {
                safeRedirect(response, "oauthError=local_account");
                clearMode(request);
                return;
            }

            if (user.getProvider() != provider) {
                safeRedirect(response, "oauthError=provider_mismatch");
                clearMode(request);
                return;
            }

            if (user.getStatus() != null && user.getStatus() != AccountStatus.ACTIVE) {
                safeRedirect(response, "oauthError=account_not_active");
                clearMode(request);
                return;
            }

            boolean dirty = false;

            if ((user.getFirstName() == null || user.getFirstName().isBlank())
                    && name != null && !name.isBlank()) {
                applyName(user, name);
                dirty = true;
            }

            if (providerId != null && !providerId.isBlank()
                    && (user.getProviderId() == null || !providerId.equals(user.getProviderId()))) {
                user.setProviderId(providerId);
                dirty = true;
            }

            if (picture != null && !picture.isBlank()
                    && (user.getProfilePicture() == null || !picture.equals(user.getProfilePicture()))) {
                user.setProfilePicture(picture);
                dirty = true;
            }

            if (user.getEmailVerified() == null || !user.getEmailVerified()) {
                user.setEmailVerified(true);
                dirty = true;
            }

            if (dirty) {
                userRepository.save(user);
            }
        }

        clearMode(request);

        final String token;
        try {
            token = jwtUtil.generateToken(user.getEmail());
        } catch (Exception e) {
            log.error("Error generating JWT for email={}", user.getEmail(), e);
            safeRedirect(response, "oauthError=token_generation_failed");
            return;
        }

        String displayName = buildDisplayName(user, name);

        String redirectUrl = UriComponentsBuilder.fromUriString(frontendBaseUrl)
                .path("/oauth2/callback")
                .queryParam("token", token)
                .queryParam("name", displayName)
                .build()
                .toUriString();

        log.info("Redirecting to: {}", redirectUrl);
        response.sendRedirect(redirectUrl);
    }

    private static void applyName(User user, String name) {
        if (name == null) {
            return;
        }

        String n = name.trim();
        if (n.isBlank()) {
            return;
        }

        String[] parts = n.split("\\s+", 2);
        user.setFirstName(parts.length > 0 ? parts[0] : n);
        user.setLastName(parts.length > 1 ? parts[1] : "");
    }

    private static String buildDisplayName(User user, String fallbackName) {
        String displayName = fallbackName != null ? fallbackName.trim() : "";
        if (!displayName.isBlank()) {
            return displayName;
        }

        String fn = user.getFirstName() != null ? user.getFirstName().trim() : "";
        String ln = user.getLastName() != null ? user.getLastName().trim() : "";
        displayName = (fn + " " + ln).trim();

        if (!displayName.isBlank()) {
            return displayName;
        }

        return user.getEmail();
    }

    private static String pickFirst(Map<String, Object> attrs, String... keys) {
        for (String key : keys) {
            Object value = attrs.get(key);
            if (value != null) {
                String s = String.valueOf(value);
                if (!s.isBlank()) {
                    return s;
                }
            }
        }
        return null;
    }

    private static void clearMode(HttpServletRequest request) {
        try {
            if (request.getSession(false) != null) {
                request.getSession(false)
                        .removeAttribute(OAuth2ModeController.OAUTH_MODE_SESSION_KEY);
            }
        } catch (Exception ignored) {
        }
    }

    private void safeRedirect(HttpServletResponse response, String query) {
        try {
            String url = UriComponentsBuilder.fromUriString(frontendBaseUrl)
                    .path("/login")
                    .query(query)
                    .build()
                    .toUriString();

            response.sendRedirect(url);
        } catch (IOException ex) {
            log.error("Failed to redirect to frontend for error: {}", query, ex);
        }
    }
}