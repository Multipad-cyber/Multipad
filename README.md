# Multipad
Combining multiple One-Time-Pads to create near endless Random Data for encryption

The core idea is that when XORing different OTPs (one-time pads) together, this creates a new OTP.

So let's say we have 100 OTPs and we select 10 random ones we would get 17.3 trillion possible combinations (Those numbers can change, possible would also be 50 of 300)

Those 17 trillion OTPs should be completely unique. Of course, these aren't true OTPs because they're used multiple times, so they're just chunks of good random data. So lets call them MultiPADs instead.

# Setup:

Alice and Bob both need to have the same set of MultiPADs. This requires securely exchanging the MultiPAD pool once.

Alice now selects 10 random MultiPADs and XORs them with the message. The first 12 bytes of the message are all zeros, then comes the actual message data. Alice then reveals 6 of the 10 pads used to encrypt the message in cleartext.

Why 6 of 10? its important to not reveal as little information as possible so the attacker cant do a linear algebra calculation. Why not hide all of them? because that would make it impossible for Bob to find out which keys are missing. 

# Decryption:

Bob loads the 6 revealed MultiPADs and tries to find the remaining 4 pads with brute force. Bob knows that the first 12 bits should be all zero so he brut forces all combinations of the 4 missing MultiPads.


# Forward Secrecy:

To make this even more secure, we send new MultiPADs (encrypted with this system of course) to replace old MultiPADs both at the sender and receiver. For example: We generate a new pad, prepare to replace pad #42, encrypt it with our system, and send it to Bob. Bob decrypts and then replaces his old pad #42 with the newly received pad.

This has an interesting effect: even when an attacker gets your current pad pool, they can't decrypt old messages (this depends on how often pads are replaced it needs at least one new pad in the mix to break backward decryption).

Since linear Algebra is the main attack, we could send 10% random data so that it becomes extremly difficult to set up equations. 
