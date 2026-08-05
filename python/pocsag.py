import galois
import json
import logging
import os
import sys
from datetime import datetime
from udp_interface import UdpInterface

#logging.basicConfig(level=logging.DEBUG)
logging.basicConfig(level=logging.INFO)
LOG = logging.getLogger('reader')

UDP_IP_ADDR = "127.0.0.1"  # localhost
UDP_PORT = 5125
PAYLOAD_SIZE = 1472  # default GNURadio payload size (in bytes)
FRAME_SYNC_CODE = "01111100110100100001010111011000"
IDLE_FRAME_CODE = "01111010100010011100000110010111"
CODEWORD_SIZE = 31
MESSAGE_SIZE = 21

BCH = galois.BCH(n=CODEWORD_SIZE, k=MESSAGE_SIZE)
GF = galois.GF(2)

ADDRESSES_TO_IGNORE = []
CAPCODES_TO_IGNORE = [
    1027, # EAS Testing
    3200, # EAS OTA Update
    3209, # EAS OTA Update
    3218, # OTA Update
    3227, # ?
    3236, # ?
]

def bitstr_to_gf(bitstr: str):
    return GF([int(b) for b in bitstr])

def gf_to_bitstr(gf):
    return ''.join([str(b) for b in gf])

def decode_codeword(codeword):
    return gf_to_bitstr(BCH.decode(bitstr_to_gf(codeword[:CODEWORD_SIZE])))

def decode_message(binary):
    binary_chars = [binary[i*7:(i+1)*7] for i in range(int(len(binary)/7))]
    chars = [chr(int(c[::-1], 2)) for c in binary_chars]
    return ''.join(chars).rstrip('\x00')

class CapcodeLookup(object):
    def __init__(self, file_name):
        self.file_name = file_name
        self._lookup_table = {}

    @property
    def lookup_table(self):
        if not self._lookup_table:
            self.load_data()
        return self._lookup_table

    def load_data(self):
        data = json.load(open(self.file_name, 'r'))
        for capcode in data:
            self._lookup_table[int(capcode['address'])] = capcode

    def lookup(self, address):
        return self.lookup_table.get(int(address))

CAPCODE_FILE = 'capcodes.json'
CAPCODES = CapcodeLookup(CAPCODE_FILE)

class Message(object):
    def __init__(self, address=None, capcode=None, payload=None, finalized=False):
        self.address = address
        self.capcode = capcode
        self.payload = payload
        self.finalized = finalized

    def __repr__(self):
        if not self.address:
            address = 'None'
        else:
            address = f'{self.address}/{self.capcode}'
            if self.alias:
                address = f'{self.alias} - {address}'
        return f'Message({address}, {self.decode()}, {self.finalized})'

    @property
    def agency(self):
        if not self.capcode:
            return '?'
        capcode = CAPCODES.lookup(self.capcode)
        if capcode:
            return capcode['agency']
        else:
            return '?'

    @property
    def alias(self):
        if not self.capcode:
            return '?'
        capcode = CAPCODES.lookup(self.capcode)
        if capcode:
            return capcode['alias']
        else:
            return '?'

    def decode(self):
        return decode_message(self.payload)

    def append(self, payload):
        if self.payload is None:
            self.payload = payload
        else:
            self.payload += payload

    def update(self, msg):
        self.append(msg.payload)
        self.finalized = msg.finalized


class PocsagReader(object):
    def __init__(self, file_name=None, ip_addr=None, udp_port=None, payload_size=PAYLOAD_SIZE):
        assert ((file_name and ip_addr is None and udp_port is None)
                or (file_name is None and ip_addr and udp_port)), \
                        'If file_name is specified, ip_addr and udp_port must be None.' \
                        'If ip_addr and udp_port are specified, file_name must be None' 
        self.file_name = file_name
        self.ip_addr = ip_addr
        self.udp_port = udp_port
        self.payload_size = payload_size
        self._conn = None
        self._buffer = ''
        self._fd = None

        if self.ip_addr:
            try:
                os.unlink('bits')
            except:
                pass

    @property
    def conn(self):
        if not self._conn:
            self._conn = UdpInterface(self.ip_addr, self.udp_port, self.payload_size)
            LOG.debug(f"interface instantiated")
        return self._conn

    @property
    def fd(self):
        if not self._fd:
            self._fd = open(self.file_name, 'r')
        return self._fd

    def _fetch(self):
        if self.file_name:
            self._buffer += self.fd.read(self.payload_size)
        else:
            LOG.debug(f"waiting for data")
            self.conn.clean_buffer()
            self.conn.read_socket()
            if not self.conn.buffer:
                return
            # flip bits and add them to buffer
            flipped_bits = ''.join([str(int(b) ^ 1) for b in self.conn.buffer])
            LOG.debug(f'received {len(flipped_bits)} bits')
            with open('bits', 'a') as f:
                f.write(flipped_bits)
                f.flush()
            self._buffer += flipped_bits

    def _consume(self, length):
        ret = self._buffer[:length]
        self._buffer = self._buffer[length:]
        return ret

    def consume_known(self, expected):
        actual = self.read(len(expected))
        assert actual == expected, f'Read "{actual}" but was expecting "{expected}"'

    def read(self, length):
        while length > len(self._buffer):
            LOG.debug(f"buffer has {len(self._buffer)} bytes. We need {length}. Fetching more data")
            self._fetch()
        return self._consume(length)

    def read_until(self, pattern):
        while not pattern in self._buffer:
            self._fetch()
        idx = self._buffer.index(pattern)
        return self._consume(idx)

    def process_batches(self):
        last_message = None
        while True:
            batch = PocsagBatch()
            batch.read(self)
            # print(batch.dump())
            messages = batch.get_messages()

            for msg in messages:
                if last_message:
                    if msg.address:
                        last_message.finalized = True
                        yield last_message
                        last_message = msg
                    else:
                        last_message.update(msg)
                else:
                    last_message = msg
                if last_message.finalized:
                    yield last_message
                    last_message = None


class PocsagBatch(object):
    def __init__(self):
        self.frames = []

    def dump(self, indent=0):
        return f'BATCH:\n{"\n".join([f.dump(indent + 1) for f in self.frames])}'

    def __repr__(self):
        return self.dump()

    def read(self, reader):
        reader.read_until(FRAME_SYNC_CODE)
        reader.consume_known(FRAME_SYNC_CODE)
        for frame_pos in range(8):
            frame = PocsagFrame(frame_pos)
            frame.read(reader)
            self.frames.append(frame)
       
    def is_valid(self):
        if len(self.frames) != 8:
            return False
        for frame in self.frames:
            if not frame.is_valid():
                return False
        return True

    def get_messages(self):
        messages = []
        message = None
        for frame in self.frames:
            for codeword in frame.codewords:
                if message and (codeword.is_idle() or codeword.is_address()):
                    message.finalized = True
                    messages.append(message)
                    message = None

                if codeword.is_address():
                    if message:
                        message.finalized = True
                        messages.append(message)
                    message = Message(address=codeword.address, capcode=codeword.capcode)
                elif codeword.is_message():
                    if message:
                        message.append(codeword.message)
                    else:
                        message = Message(payload=codeword.message)
        if message:
            messages.append(message)
        return messages


class PocsagFrame(object):
    def __init__(self, frame_pos):
        self.frame_pos = frame_pos
        self.codewords = []

    def dump(self, indent=0):
        ind = '  ' * indent
        return f'{ind}FRAME {self.frame_pos}:\n{"\n".join([w.dump(indent + 1) for w in self.codewords])}'

    def __repr__(self):
        return self.dump()

    def read(self, reader):
        for i in range(2):
            codeword = PocsagCodeWord(frame=self)
            codeword.read(reader)
            self.codewords.append(codeword)

    def is_valid(self):
        if len(self.codewords) != 2:
            return False
        if self.frame_pos < 0 or self.frame_pos > 7:
            return False
        for codeword in self.codewords:
            if not codeword.is_valid():
                return False
        return True


class PocsagCodeWord(object):
    """
        Abstract class for codewords
    """
    NUMERIC_MSG = 0
    TONE_ONLY_MSG = 1
    INFO_MSG = 2
    ALPHANUM_MSG = 3

    def __init__(self, frame=None):
        self.raw_word = None
        self._decoded_word = None
        self.frame = frame

    def _function_bits_display_name(self, value):
        if isinstance(value, str):
            value = int(value, 2)
        if value == self.NUMERIC_MSG:
            return 'NUM'
        elif value == self.TONE_ONLY_MSG:
            return 'TON'
        elif value == self.INFO_MSG:
            return 'INF'
        elif value == self.ALPHANUM_MSG:
            return 'ASC'
        else:
            return '***'

    def dump(self, indent=0):
        ind = '  ' * indent
        if self.is_idle():
            return f'{ind}IDLE'
        elif self.is_address():
            return f'{ind}ADDRESS({self.address}/{self.capcode}, {self._function_bits_display_name(self.function_bits)})'
        else:
            return f'{ind}MESSAGE({self.message})'

    def __repr__(self):
        return self.dump()

    @property
    def address(self):
        return int(self.decoded_word[1:19], 2)

    @property
    def capcode(self):
        if not self.frame:
            return None
        return (self.address << 3) + self.frame.frame_pos

    @property
    def message(self):
        return self.decoded_word[1:21]

    @property
    def function_bits(self):
        return self.decoded_word[19:21]

    @property
    def bch_check(self):
        return int(self.raw_word[21:30], 2)

    def read(self, reader):
        self.raw_word = reader.read(32)

    @property
    def decoded_word(self):
        if self.is_idle():
            return None
        if self._decoded_word is None:
            try:
                self._decoded_word = decode_codeword(self.raw_word)
            except:
                pass
        return self._decoded_word

    def is_valid(self):
        return self.is_idle() or self.decoded_word

    def is_idle(self):
        return self.raw_word == IDLE_FRAME_CODE

    def is_message(self):
        return not self.is_idle() and self.decoded_word[0] == '1'

    def is_address(self):
        return not self.is_idle() and not self.is_message()


if __name__ == '__main__':
    if len(sys.argv) > 1:
        reader = PocsagReader(sys.argv[1])
    else:
        reader = PocsagReader(ip_addr=UDP_IP_ADDR, udp_port=UDP_PORT)
    for msg in reader.process_batches():
        if msg.address not in ADDRESSES_TO_IGNORE and msg.capcode not in CAPCODES_TO_IGNORE:
            ts = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
            print(f'{ts}, {msg.agency}, {msg.address}/{msg.capcode}, {msg.alias}, {msg.decode()}')

