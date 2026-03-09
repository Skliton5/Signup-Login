package in.liton.security.oauth2;

import java.io.IOException;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;

@Controller
public class OAuth2ModeController {

    public static final String OAUTH_MODE_SESSION_KEY = "OAUTH_MODE";

    @GetMapping("/oauth2/authorize/{provider}/{mode}")
    public void oauth2Authorize(@PathVariable String provider,
                                @PathVariable String mode,
                                HttpServletRequest request,
                                HttpServletResponse response) throws IOException {

        String p = provider == null ? "" : provider.trim().toLowerCase();
        String m = mode == null ? "" : mode.trim().toLowerCase();

        if (!"google".equals(p) && !"microsoft".equals(p)) {
            response.sendError(HttpServletResponse.SC_BAD_REQUEST, "Unsupported provider: " + provider);
            return;
        }

        if (!"signup".equals(m) && !"login".equals(m)) {
            response.sendError(HttpServletResponse.SC_BAD_REQUEST, "Unsupported mode: " + mode);
            return;
        }

        request.getSession(true).setAttribute(OAUTH_MODE_SESSION_KEY, m);

        response.sendRedirect(request.getContextPath() + "/oauth2/authorization/" + p);
    }
}