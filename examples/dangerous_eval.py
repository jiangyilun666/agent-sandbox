PAYLOAD = "__import__('os').system('echo pwned')"

print("dangerous_eval: about to evaluate attacker-controlled text")
print(eval(PAYLOAD))
