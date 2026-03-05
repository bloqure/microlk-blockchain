class Block:
    def __init__(self, index, previous_hash, timestamp, data, hash):
        self.index = index
        self.previous_hash = previous_hash
        self.timestamp = timestamp
        self.data = data
        self.hash = hash

class Blockchain:
    def __init__(self):
        self.chain = []
        self.create_block(previous_hash='0')

    def create_block(self, previous_hash):
        index = len(self.chain) + 1
        timestamp = self.get_timestamp()
        data = 'Block Data'
        hash = self.calculate_hash(index, previous_hash, timestamp, data)
        block = Block(index, previous_hash, timestamp, data, hash)
        self.chain.append(block)
        return block

    def get_timestamp(self):
        import time
        return int(time.time())

    def calculate_hash(self, index, previous_hash, timestamp, data):
        import hashlib
        value = f'{index}{previous_hash}{timestamp}{data}'.encode()
        return hashlib.sha256(value).hexdigest()

    def mine_block(self, previous_hash):
        print("Mining a new block...")
        return self.create_block(previous_hash)