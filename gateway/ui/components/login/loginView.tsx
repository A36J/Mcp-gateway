// The gateway's sign-in page: single sign-on through the configured identity
// provider, plus the break-glass administrator's password form.
import { LanguageSwitcher } from "@/components/language-switcher";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { useBranding } from "@/lib/hooks/useBranding";
import { getErrorMessage, useLoginMutation } from "@/lib/store/apis";
import { DEFAULT_POST_LOGIN_PATH, getLoginGotoFromSearch } from "@/lib/utils/loginGoto";
import { getApiBaseUrl } from "@/lib/utils/port";
import { useNavigate } from "@tanstack/react-router";
import { Eye, EyeOff, KeyRound, LogIn } from "lucide-react";
import { useTheme } from "next-themes";
import { useEffect, useState } from "react";

interface SSOConfig {
	enabled: boolean;
	provider?: string;
	login_url?: string;
}

// Why a sign-in was refused, by the reason code the gateway sends back.
const REFUSAL_MESSAGES: Record<string, string> = {
	sign_in_expired: "The sign-in took too long or was already used. Please try again.",
	provider_error: "Your identity provider reported an error. Please try again.",
	provider_changed: "The identity provider changed while you were signing in. Please try again.",
	token_invalid: "Your identity provider's response could not be verified.",
	sign_in_failed: "Sign-in failed. Please try again.",
	no_role_attribute: "Your account has no role for this gateway. Ask an administrator to grant you access.",
	no_matching_role: "Your account has no role for this gateway. Ask an administrator to grant you access.",
	unknown_role: "Your account maps to a role that does not exist. Ask an administrator to check the role mappings.",
	no_role: "Your account has no role for this gateway. Ask an administrator to grant you access.",
	user_disabled: "Your account is disabled.",
	email_conflict: "An account with your email already exists. Ask an administrator to link it.",
	no_email: "Your identity provider did not share an email address.",
};

export function refusalMessage(code: string | null): string {
	if (!code) return "";
	const reason = code.startsWith("access_denied:") ? code.slice("access_denied:".length) : code;
	return REFUSAL_MESSAGES[reason] ?? "Sign-in was refused.";
}

export default function LoginView() {
	const { resolvedTheme } = useTheme();
	const [mounted, setMounted] = useState(false);
	const [sso, setSSO] = useState<SSOConfig | null>(null);
	const [showPasswordForm, setShowPasswordForm] = useState(false);
	const [username, setUsername] = useState("");
	const [password, setPassword] = useState("");
	const [showPassword, setShowPassword] = useState(false);
	const [errorMessage, setErrorMessage] = useState("");
	const [login, { isLoading }] = useLoginMutation();
	const navigate = useNavigate();
	const { logoSrc, logoAlt } = useBranding(mounted && resolvedTheme === "dark");

	useEffect(() => {
		setMounted(true);
		setErrorMessage(refusalMessage(new URLSearchParams(window.location.search).get("error")));
		fetch(`${getApiBaseUrl()}/scim/oauth/config`, { credentials: "include" })
			.then((res) => (res.ok ? res.json() : { enabled: false }))
			.then((cfg: SSOConfig) => {
				setSSO(cfg);
				if (!cfg.enabled) setShowPasswordForm(true);
			})
			.catch(() => {
				setSSO({ enabled: false });
				setShowPasswordForm(true);
			});
	}, []);

	const goto = () => getLoginGotoFromSearch(window.location.search) ?? DEFAULT_POST_LOGIN_PATH;

	const startSSO = () => {
		if (!sso?.login_url) return;
		window.location.href = `${sso.login_url}?redirect=${encodeURIComponent(goto())}`;
	};

	const handleSubmit = async (e: React.FormEvent) => {
		e.preventDefault();
		setErrorMessage("");
		try {
			await login({ username, password }).unwrap();
			navigate({ href: goto() });
		} catch (err) {
			setErrorMessage(getErrorMessage(err) || "Invalid username or password.");
		}
	};

	return (
		<div className="relative flex min-h-screen items-center justify-center p-4">
			<div className="absolute top-4 right-4">
				<LanguageSwitcher />
			</div>
			<div className="w-full max-w-md">
				<div className="border-border bg-card w-full space-y-6 rounded-sm border p-8" data-testid="gw-login">
					<div className="flex items-center justify-center">
						<img src={logoSrc} alt={logoAlt} width={160} height={36} className="max-h-[40px] w-auto max-w-[220px] object-contain" />
					</div>
					<div className="space-y-2 text-center">
						<h1 className="text-foreground text-lg font-semibold">Sign in</h1>
						<p className="text-muted-foreground text-sm">
							{sso?.enabled ? `Use your ${sso.provider ?? "organization"} account.` : "Sign in with the administrator account."}
						</p>
					</div>

					{errorMessage && (
						<div className="bg-destructive/10 text-destructive rounded-sm p-3 text-sm" role="alert">
							{errorMessage}
						</div>
					)}

					{sso?.enabled && (
						<Button type="button" className="h-9 w-full text-sm" onClick={startSSO} data-testid="gw-sso-button">
							<LogIn className="mr-2 h-4 w-4" />
							Continue with {sso.provider}
						</Button>
					)}

					{sso?.enabled && !showPasswordForm && (
						<button
							type="button"
							className="text-muted-foreground hover:text-foreground mx-auto flex items-center gap-1 text-xs"
							onClick={() => setShowPasswordForm(true)}
						>
							<KeyRound className="h-3 w-3" />
							Administrator sign-in
						</button>
					)}

					{showPasswordForm && (
						<form onSubmit={handleSubmit} className="space-y-5" data-testid="gw-password-form">
							<div className="space-y-2">
								<Label htmlFor="username" className="text-sm font-medium">
									Email
								</Label>
								<Input id="username" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} className="text-sm" required />
							</div>
							<div className="space-y-2">
								<Label htmlFor="password" className="text-sm font-medium">
									Password
								</Label>
								<div className="relative">
									<Input
										id="password"
										type={showPassword ? "text" : "password"}
										autoComplete="current-password"
										value={password}
										onChange={(e) => setPassword(e.target.value)}
										className="pr-10 text-sm"
										required
									/>
									<button
										type="button"
										aria-label={showPassword ? "Hide password" : "Show password"}
										onClick={() => setShowPassword((v) => !v)}
										className="text-muted-foreground hover:text-foreground absolute top-1/2 right-3 -translate-y-1/2 transition-colors"
									>
										{showPassword ? <EyeOff className="h-4 w-4" /> : <Eye className="h-4 w-4" />}
									</button>
								</div>
							</div>
							<Button type="submit" variant={sso?.enabled ? "outline" : "default"} className="h-9 w-full text-sm" isLoading={isLoading} disabled={isLoading}>
								Sign in
							</Button>
						</form>
					)}
				</div>
			</div>
		</div>
	);
}
