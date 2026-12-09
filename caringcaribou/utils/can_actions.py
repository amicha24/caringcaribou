from sys import stdout
import caringcaribou.utils.constants as constants
import can
import time


MESSAGE_DELAY = 0.1
DELAY_STEP = 0.02
NOTIFIER_STOP_DURATION = 0.5

# Global CAN interface setting, which can be set through the -i flag to caringcaribou.py
# The value None corresponds to the default CAN interface (typically can0)
DEFAULT_INTERFACE = None

# Global CAN FD settings, which can be set through the -fd and -brs flags to caringcaribou.py
# When CAN FD is enabled, all frames are sent as CAN FD frames (needed on CAN FD-only buses)
CAN_FD_ENABLED = False
# Bit rate switch (BRS) - send the data phase of CAN FD frames at the higher data bit rate
CAN_FD_BITRATE_SWITCH = False


def create_bus():
    """Creates a CAN bus instance using the global interface and CAN FD settings.

    :return: CAN bus instance
    :rtype: can.BusABC
    """
    if CAN_FD_ENABLED:
        return can.Bus(DEFAULT_INTERFACE, fd=True)
    return can.Bus(DEFAULT_INTERFACE)


def max_message_length():
    """Returns the maximum data length of a single CAN frame, based on the global CAN FD setting.

    :rtype: int
    """
    if CAN_FD_ENABLED:
        return constants.MAX_MESSAGE_LENGTH_FD
    return constants.MAX_MESSAGE_LENGTH


def create_message(arb_id, data, is_extended=None, is_error=False, is_remote=False, is_fd=None, padding=0x00):
    """Creates a can.Message, applying the global CAN FD settings.

    CAN FD frames longer than 8 bytes must have one of the lengths in constants.CAN_FD_DATA_LENGTHS,
    so such data is padded with 'padding' up to the next valid length.

    :param arb_id: int arbitration ID
    :param data: list of ints - data bytes
    :param is_extended: bool forcing extended arbitration ID, or None to decide based on arb_id
    :param is_error: bool indicating whether this is an error frame
    :param is_remote: bool indicating whether this is a remote frame
    :param is_fd: bool forcing a CAN FD frame, or None to use the global CAN FD setting
    :param padding: int value used to pad CAN FD data to a valid length
    :return: CAN message
    :rtype: can.Message
    """
    if is_extended is None:
        is_extended = arb_id > constants.ARBITRATION_ID_MAX
    if is_fd is None:
        is_fd = CAN_FD_ENABLED
    # Remote frames do not exist in CAN FD
    if is_remote:
        is_fd = False
    bitrate_switch = False
    if is_fd:
        bitrate_switch = CAN_FD_BITRATE_SWITCH
        data = list(data)
        if len(data) not in constants.CAN_FD_DATA_LENGTHS:
            padded_length = min(length for length in constants.CAN_FD_DATA_LENGTHS if length >= len(data))
            data.extend([padding] * (padded_length - len(data)))
    return can.Message(arbitration_id=arb_id,
                       data=data,
                       is_extended_id=is_extended,
                       is_error_frame=is_error,
                       is_remote_frame=is_remote,
                       is_fd=is_fd,
                       bitrate_switch=bitrate_switch)


def auto_blacklist(bus, duration, classifier_function, print_results):
    """Listens for false positives on the CAN bus and generates an arbitration ID blacklist.

    Finds all can.Message <msg> on 'bus' where 'classifier_function(msg)' evaluates to True.
    Terminates after 'duration' seconds and returns a set of all matching arbitration IDs.
    Prints progress, time countdown and list of results if 'print_results' is True.

    :param bus: CAN bus instance
    :param duration: duration in seconds
    :param classifier_function: function which, when called upon a can.Message instance,
                                returns a bool indicating if it should be blacklisted
    :param print_results: whether progress and results should be printed to stdout
    :type bus: can.Bus
    :type duration: float
    :type classifier_function: function
    :type print_results: bool
    :return set of matching arbitration IDs to blacklist
    :rtype set(int)
    """
    if print_results:
        print("Scanning for arbitration IDs to blacklist")
    blacklist = set()
    start_time = time.time()
    end_time = start_time + duration
    while time.time() < end_time:
        if print_results:
            time_left = end_time - time.time()
            num_matches = len(blacklist)
            print("\r{0:> 5.1f} seconds left, {1} found".format(time_left, num_matches), end="")
            stdout.flush()
        # Receive message
        msg = bus.recv(0.1)
        if msg is None:
            continue
        # Classify
        if classifier_function(msg):
            # Add to blacklist
            blacklist.add(msg.arbitration_id)
    if print_results:
        num_matches = len(blacklist)
        print("\r  0.0 seconds left, {0} found".format(num_matches), end="")
        if len(blacklist) > 0:
            print("\n  Detected IDs: {0}".format(" ".join(sorted(list(map(hex, blacklist))))))
        else:
            print()
    return blacklist


class CanActions:

    def __init__(self, arb_id=None, notifier_enabled=True):
        """
        CanActions constructor

        :param arb_id: int default arbitration ID for object or None
        :param notifier_enabled: bool indicating whether a notifier for incoming message callbacks should be enabled
        """
        self.bus = create_bus()
        self.arb_id = arb_id
        self.bruteforce_running = False
        self.notifier = None
        if notifier_enabled:
            self.enable_notifier()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        if self.notifier is not None:
            self.disable_notifier()
        self.bus.shutdown()

    def enable_notifier(self):
        self.notifier = can.Notifier(self.bus, listeners=[])

    def disable_notifier(self):
        self.clear_listeners()
        # Prevent threading errors by stopping notifier gracefully
        self.notifier.stop(NOTIFIER_STOP_DURATION)
        self.notifier = None

    def add_listener(self, listener):
        self.notifier.listeners.append(listener)

    def clear_listeners(self):
        self.notifier.listeners = []

    def set_listener(self, listener):
        self.clear_listeners()
        self.add_listener(listener)

    def send(self, data, arb_id=None, is_extended=None, is_error=False, is_remote=False, is_fd=None):
        """
        Sends a CAN message on the bus.

        :param data: list of ints - data bytes
        :param arb_id: int arbitration ID, or None to use self.arb_id
        :param is_extended: bool forcing extended arbitration ID, or None to decide based on arb_id
        :param is_error: bool indicating whether this is an error frame
        :param is_remote: bool indicating whether this is a remote frame
        :param is_fd: bool forcing a CAN FD frame, or None to use the global CAN FD setting
        """
        # Handle message larger than the standard format allows
        if len(data) > constants.MAX_MESSAGE_LENGTH:
            if len(data) > constants.MAX_MESSAGE_LENGTH_FD:
                raise IndexError("Invalid CAN message length: {0}".format(len(data)))
            # Force CAN FD (Flexible Data-Rate) message if this is supported by the bus
            if CAN_FD_ENABLED or self.bus.protocol == can.bus.CanProtocol.CAN_FD:
                is_fd = True
            else:
                raise IndexError("Invalid CAN message length: {0} (enable CAN FD with the -fd flag to send up to "
                                 "{1} bytes)".format(len(data), constants.MAX_MESSAGE_LENGTH_FD))
        # Fallback to default arbitration ID (self.arb_id) if no other ID is specified
        if arb_id is None:
            if self.arb_id is None:
                raise ValueError("Arbitration ID must be set through either 'arb_id' argument or self.arb_id")
            arb_id = self.arb_id
        msg = create_message(arb_id, data, is_extended=is_extended, is_error=is_error, is_remote=is_remote,
                             is_fd=is_fd)
        self.bus.send(msg)

    def bruteforce_arbitration_id(self, data, callback, min_id, max_id,
                                  callback_end=None):
        # Set limits
        if min_id is None:
            min_id = constants.ARBITRATION_ID_MIN
        if max_id is None:
            if min_id <= constants.ARBITRATION_ID_MAX:
                max_id = constants.ARBITRATION_ID_MAX
            else:
                # If min_id is extended, use an extended default max_id as well
                max_id = constants.ARBITRATION_ID_MAX_EXTENDED
        # Sanity checks
        if min_id > max_id:
            if callback_end:
                callback_end("Invalid range: min > max")
            return
        # Start bruteforce
        self.bruteforce_running = True
        for arb_id in range(min_id, max_id + 1):
            self.notifier.listeners = [callback(arb_id)]
            # Use standard addressing (11 bits arbitration ID) instead of extended (29 bits) when possible
            msg = create_message(arb_id, data)
            self.bus.send(msg)
            time.sleep(MESSAGE_DELAY)
            # Return if stopped by calling module
            if not self.bruteforce_running:
                self.clear_listeners()
                return
        # Callback if bruteforce finished without being stopped
        if callback_end:
            self.clear_listeners()
            callback_end("Bruteforce of range 0x{0:x}-0x{1:x} completed".format(min_id, max_id))

    def bruteforce_data(self, data, bruteforce_index, callback, min_value=constants.BYTE_MIN,
                        max_value=constants.BYTE_MAX, callback_end=None):
        self.bruteforce_running = True
        for value in range(min_value, max_value + 1):
            self.notifier.listeners = [callback(value)]
            data[bruteforce_index] = value
            self.send(data)
            time.sleep(MESSAGE_DELAY)
            if not self.bruteforce_running:
                self.notifier.listeners = []
                return
        if callback_end:
            self.notifier.listeners = []
            callback_end()

    def bruteforce_data_new(self, data, bruteforce_indices, callback,
                            min_value=constants.BYTE_MIN, max_value=constants.BYTE_MAX,
                            callback_done=None):
        def send(msg_data, idxs):
            self.notifier.listeners = [callback(["{0:02x}".format(msg_data[a]) for a in idxs])]
            self.send(msg_data)
            self.current_delay = 0.2
            while self.current_delay > 0.0:
                time.sleep(DELAY_STEP)
                self.current_delay -= DELAY_STEP
            if not self.bruteforce_running:
                self.notifier.listeners = []
                return

        def bruteforce(idx):
            if idx >= len(bruteforce_indices):
                send(data, bruteforce_indices)
                return
            for i in range(min_value, max_value + 1):
                data[bruteforce_indices[idx]] = i
                bruteforce(idx + 1)

        # Make sure that the data array is correctly initialized for the bruteforce
        for idx_i in bruteforce_indices:
            data[idx_i] = 0
        bruteforce(0)
        if callback_done:
            callback_done("Scan finished")

    def send_single_message_with_callback(self, data, callback):
        self.set_listener(callback)
        self.send(data)

    def bruteforce_stop(self):
        self.bruteforce_running = False
