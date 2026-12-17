// Tells the key sheet's reader why the key's access and limits can't be
// edited here: they come from an access profile.
import { Alert, AlertDescription } from "@/components/ui/alert";
import type { UserAccessProfile } from "@enterprise/lib/types/accessProfile";
import { ShieldCheck } from "lucide-react";

interface ManagedVirtualKeyNoticeProps {
	isManagedByProfile: boolean;
	managingProfile?: UserAccessProfile;
	ownerGoverned?: boolean;
}

export default function ManagedVirtualKeyNotice({ isManagedByProfile, managingProfile, ownerGoverned }: ManagedVirtualKeyNoticeProps) {
	if (!isManagedByProfile && !ownerGoverned) return null;
	const text = isManagedByProfile
		? `This key is governed by ${managingProfile ? `the "${managingProfile.name}" access profile` : "its owner's access profiles"}. Providers, models and limits come from the profile; edit the profile to change them.`
		: "This key's owner holds an access profile, which decides its providers, models and limits.";
	return (
		<Alert data-testid="gw-managed-key-notice">
			<ShieldCheck className="h-4 w-4" />
			<AlertDescription>{text}</AlertDescription>
		</Alert>
	);
}
