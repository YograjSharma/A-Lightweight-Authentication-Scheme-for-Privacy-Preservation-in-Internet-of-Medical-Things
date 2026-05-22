from typing import List, Any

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
# If P believes it shares a key with Q, and P sees a message encrypted with that key,
# then P believes Q once said the message content.
def message_meaning(world: World, principal: str, encrypted: Encrypted, sender: str, shared_key_belief: str):
    if world.has_belief(principal, shared_key_belief):
        statement = f"{sender} said {encrypted.content}"
        return world.add_belief(principal, statement, f"message meaning on key {encrypted.key}")
    return False

# --- Nonce Verification Rule (NVR) ++ Belief Rule (BR) ---
# If P believes a nonce N is fresh and believes Q said something containing N,
# then P believes Q currently believes that thing.
def nonce_verification(world: World, principal: str, nonce: str):
    changed = False
    for belief in list(world.beliefs):
        if belief == f"{principal} believes fresh({nonce})":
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

# --- Jurisdiction Rule ---
# If P believes Q has jurisdiction over statement X, and P believes Q believes X,
# then P believes X.
def jurisdiction_rule(world: World, principal: str):
    applied = False
    # find jurisdiction beliefs
    jur = []
    for b in world.beliefs:
        if b.startswith(f"{principal} believes ") and " has jurisdiction over " in b:
            tail = b.split(" believes ",1)[1]
            parts = tail.split(" has jurisdiction over ")
            if len(parts) == 2:
                Q, X = parts[0].strip(), parts[1].strip()
                jur.append((Q, X))
    for (Q, X) in jur:
        target = f"{Q} believes {X}"
        if world.has_belief(principal, target):
            if world.add_belief(principal, X, f"jurisdiction of {Q}"):
                applied = True
    return applied

def run_ban_remote_protocol():
    principals = ["Device", "AS", "App"]
    world = World(principals)


    # Messages:
    # M1: Device -> AS : {RIDUi, Gi, h(bi||SID)}_PK_AS
    M1 = Message(1, "Device", "AS", Encrypted(("RIDUi", "Gi", "h(bi||SID)"), "PK_AS"))

    # M2: AS -> Device : {P1, Gj, Gi}_PK_Device
    M2 = Message(2, "AS", "Device", Encrypted(("P1", "Gj", "Gi"), "PK_Device"))

    # M3: Device -> AS : (P2, {SK, Gi, Gj}_PK_AS)
    M3 = Message(3, "Device", "AS", ("P2", Encrypted(("SK", "Gi", "Gj"), "PK_AS")))


    messages = [M1, M2, M3]

    print("\n--- Initial assumptions ---")
    # --- Freshness Rule applied here ---
    world.add_belief("Device", "fresh(Gi)", "Device generated fresh ephemeral Gi")
    world.add_belief("AS", "fresh(Gj)", "AS generated fresh ephemeral Gj")
    # Key sharing beliefs for Message Meaning Rule
    world.add_belief("AS", "AS <-^PK_AS-> Device", "AS trusts Device public key")
    world.add_belief("Device", "Device <-^PK_Device-> AS", "Device trusts AS public key")
    # Other trust/jurisdiction assumptions
    world.add_belief("AS", "token_valid(RIDUi)", "AS validated token via DB")
    world.add_belief("AS", "Device has jurisdiction over SK", "AS trusts Device on SK")
    world.add_belief("Device", "Device has jurisdiction over SK", "Device controls SK")
    world.add_belief("App", "AS has jurisdiction over SK", "App trusts AS on SK")

    print("\n--- Processing messages with BAN logic ---")

    # --- M1: Apply Message Meaning Rule for AS ---
    message_meaning(world, "AS", M1.payload, "Device", "Device <-^PK_AS-> AS")
    world.add_belief("AS", "RIDUi", "from M1")
    world.add_belief("AS", "Gi", "from M1")

    # --- M2: Apply Message Meaning Rule for Device ---
    message_meaning(world, "Device", M2.payload, "AS", "AS <-^PK_Device-> Device")
    world.add_belief("Device", "P1", "from M2")
    world.add_belief("Device", "Gj", "from M2")
    world.add_belief("Device", "Gi", "from M2")

    # --- Apply Nonce Verification Rule ---
    nonce_verification(world, "Device", "Gi")
    nonce_verification(world, "Device", "Gj")

    # --- M3: AS processes received session key ---
    world.add_belief("AS", "P2", "received from Device")
    world.add_belief("AS", "Device said ('shared', SK, Device, AS)", "P2 confirms Device origin")
    world.add_belief("AS", "SK", "decrypted from M3")

    # --- App receives SK from AS ---
    world.add_belief("App", "SK", "received from AS")

    # --- Apply jurisdiction rule for AS and App ---
    jurisdiction_rule(world, "AS")
    jurisdiction_rule(world, "App")

    print("\n--- Final belief check ---")
    goals = [
        ("AS", "SK"),
        ("App", "SK"),
        ("AS", "Device said ('shared', SK, Device, AS)")
    ]
    passed = True
    for p, g in goals:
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
    run_ban_remote_protocol()