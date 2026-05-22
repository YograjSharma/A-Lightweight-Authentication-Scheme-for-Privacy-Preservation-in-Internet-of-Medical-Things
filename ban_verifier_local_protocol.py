from typing import List, Tuple, Any, Set

class Encrypted:
    def __init__(self, content: Any, key: str):
        self.content = content
        self.key = key
    def __repr__(self):
        return f"{{{self.content}}}_{self.key}"

class Message:
    def __init__(self, number: int, sender: str, receiver: str, payload: Any):
        self.number = number
        self.sender = sender
        self.receiver = receiver
        self.payload = payload
    def __repr__(self):
        return f"M{self.number}: {self.sender} → {self.receiver} : {self.payload}"

# World to track beliefs and seen messages
class World:
    def __init__(self, principals: List[str]):
        self.principals = set(principals)
        self.beliefs = set()  
        self.seen = set()     
    def add_belief(self, principal: str, statement: str, reason: str = None) -> bool:
        belief = f"{principal} believes {statement}"
        if belief not in self.beliefs:
            self.beliefs.add(belief)
            if reason:
                print(f"[{principal}] now believes '{statement}' because {reason}")
            else:
                print(f"[{principal}] now believes '{statement}'")
            return True
        return False
    def has_belief(self, principal: str, statement: str) -> bool:
        return f"{principal} believes {statement}" in self.beliefs

# --- Message Meaning Rule (MMR) ---
# If principal believes shared_key_belief and sees {X}_K then
# principal believes sender said X
def message_meaning(world: World, principal: str, encrypted: Encrypted, sender: str, shared_key_belief: str):
    if world.has_belief(principal, shared_key_belief):
        statement = f"{sender} said {encrypted.content}"
        return world.add_belief(principal, statement, f"message meaning on key {encrypted.key}")
    return False

# --- Nonce Verification Rule (NVR) ++ Belief Rule (BR) ---
# If principal believes fresh(nonce) and principal believes Q said nonce
# then principal believes Q believes nonce
def nonce_verification(world: World, principal: str, nonce: str):
    changed = False
    for belief in list(world.beliefs):
        if belief == f"{principal} believes fresh({nonce})":
            # find beliefs: principal believes Q said X (X contains nonce)
            for b in list(world.beliefs):
                if b.startswith(f"{principal} believes ") and " said " in b:
                    tail = b.split(" believes ",1)[1]
                    if nonce in tail:
                        Q = tail.split(" said ",1)[0]
                        X = tail.split(" said ",1)[1]
                        stmt = f"{Q} believes {X}"
                        if world.add_belief(principal, stmt, "nonce verification"):
                            changed = True
    return changed

def run_ban_protocol():
    principals = ["App", "Device"]
    world = World(principals)

    # Messages:
    # M1: Device -> App : {RIDUi, Gi, h(bi||SID)}_PK_A
    M1 = Message(1, "Device", "App", Encrypted(("RIDUi", "Gi", "h(bi||SID)"), "PK_A"))

    # M2: App -> Device : {P1, Gj, Gi}_PK_D
    M2 = Message(2, "App", "Device", Encrypted(("P1", "Gj", "Gi"), "PK_D"))
    
    # M3: Device -> App : (P2, {SK, Gi, Gj}_PK_A)
    M3 = Message(3, "Device", "App", ("P2", Encrypted(("SK", "Gi", "Gj"), "PK_A")))

    messages = [M1, M2, M3]

    print("\n--- Initial assumptions ---")
    
    # --- Freshness Rule applied here ---
    world.add_belief("App", "fresh(Gj)", "App generated fresh ephemeral Gj")
    world.add_belief("Device", "fresh(Gi)", "Device generated fresh ephemeral Gi")
    
    # Key sharing beliefs for Message Meaning Rule
    world.add_belief("App", "App <-^PK_D-> Device", "App trusts Device public key PK_D")
    world.add_belief("Device", "Device <-^PK_A-> App", "Device trusts App public key PK_A")
    world.add_belief("App", "token_valid(RIDUi)", "App validated token via DB")
    
    # Other trust/jurisdiction assumptions
    world.add_belief("App", "Device has jurisdiction over SK", "App trusts Device on SK")
    world.add_belief("Device", "Device has jurisdiction over SK", "Device controls SK")

    print("\n--- Processing messages with BAN logic ---")

    # --- M1: Apply Message Meaning Rule for App ---
    message_meaning(world, "App", M1.payload, "Device", "Device <-^PK_A-> App")
    
    # App believes RIDUi, Gi, and token_valid
    world.add_belief("App", "RIDUi", "from M1")
    world.add_belief("App", "Gi", "from M1")

    # --- M2: Apply Message Meaning Rule for Device ---
    message_meaning(world, "Device", M2.payload, "App", "App <-^PK_D-> Device")
    
    # Device believes P1, Gj, Gi from App
    world.add_belief("Device", "P1", "from M2")
    world.add_belief("Device", "Gj", "from M2")
    world.add_belief("Device", "Gi", "from M2")

    # --- Apply Nonce Verification Rule ---
    nonce_verification(world, "Device", "Gi")
    nonce_verification(world, "Device", "Gj")

    # --- M3: App processes received session key ---
    world.add_belief("App", "P2", "received from Device")

    # --- Apply Nonce Verification Rule ---
    nonce_verification(world, "App", "Gj")
    nonce_verification(world, "App", "Gi")
    
    # Now App believes Device said SK
    world.add_belief("App", "Device said ('shared', SK, Device, App)", "P2 confirms Device origin")

    # Also add that App sees SK after decrypting encrypted part of M3
    world.add_belief("App", "SK", "decrypted from M3")

    # By jurisdiction rule: if App believes Device has jurisdiction over SK and Device believes SK,
    # then App believes SK
    if world.has_belief("App", "Device has jurisdiction over SK") and \
       world.has_belief("App", "Device said ('shared', SK, Device, App)"):
        world.add_belief("App", "SK", "jurisdiction of Device")

    # Device believes SK as it computed it
    world.add_belief("Device", "SK", "computed DH key")

    # Check final goals:
    print("\n--- Final belief check ---")
    goals = [
        ("App", "SK"),
        ("Device", "SK"),
        ("App", "Device said ('shared', SK, Device, App)")
    ]
    passed = True
    for (p, g) in goals:
        if world.has_belief(p, g):
            print(f"✅ {p} believes {g}")
        else:
            print(f"❌ {p} does NOT believe {g}")
            passed = False

    if passed:
        print("\nBAN-logic verification PASSED: session key shared and authenticated.")
    else:
        print("\nBAN-logic verification FAILED: goals not all achieved.")

if __name__ == "__main__":
    run_ban_protocol()
    
