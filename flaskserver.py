import os
import json
import base64
import logging
import time
from flask import Flask, request, jsonify, abort
from .server import PINServerECDH, PINServerECDHv1, PINServerECDHv2
from .pindb import PINDb, InvalidRequest
from wallycore import AES_KEY_LEN_256, AES_BLOCK_LEN, HMAC_SHA256_LEN
from dotenv import load_dotenv

# Time we will retain active sessions, in seconds.
# ie. maximum time allowed 'start_handshake' (which creates the session)
# and the get-/set-pin call, which utilises it.
# Can be set in environment, defaults to 5mins
load_dotenv()
SESSION_LIFETIME = int(os.environ.get('SESSION_LIFETIME', 300))
# Ceiling on v1 sessions held in memory.
# Can be set in environment, defaults to 5000
MAX_SESSIONS = int(os.environ.get('MAX_SESSIONS', 5000))


def flask_server():
    # python -O silently strips assert statements, so refuse to run unchecked
    if not __debug__:
        raise Exception('Refusing to run with assertions disabled (python -O)')

    # Load, verify, and cache server static key at startup
    # (Refuse to start if key non-existing or invalid)
    PINServerECDH.load_private_key()

    sessions = {}
    app = Flask(__name__)

    def _cleanup_expired_sessions():
        # Sessions are kept in the order they started, so remove the oldest until one is still live
        time_now = int(time.time())
        while sessions:
            ske, session = next(iter(sessions.items()))
            if time_now - session.time_started < SESSION_LIFETIME:
                break
            del sessions[ske]

    @app.route('/', methods=['GET'])
    def alive():
        return ""

    @app.route('/start_handshake', methods=['POST'])
    def start_handshake_route():
        app.logger.debug('Number of sessions {}'.format(len(sessions)))

        # Reject before generating a key
        _cleanup_expired_sessions()
        if len(sessions) >= MAX_SESSIONS:
            abort(503)

        # Create a new ephemeral server/session and get its signed pubkey
        e_ecdh_server = PINServerECDHv1()
        pubkey, sig = e_ecdh_server.get_signed_public_key()
        ske = pubkey.hex()

        # Cache new session
        sessions[ske] = e_ecdh_server

        # Return response
        return jsonify({'ske': ske,
                        'sig': sig.hex()})

    # NOTE: explicit fields in protocol v1
    def _complete_server_call_v1(pin_func, udata):
        ske = udata['ske']
        assert 'replay_counter' not in udata

        # Get associated session (ensuring not stale)
        _cleanup_expired_sessions()
        e_ecdh_server = sessions[ske]

        # get/set pin and get response data
        encrypted_key, hmac = e_ecdh_server.call_with_payload(
                bytes.fromhex(udata['cke']),
                bytes.fromhex(udata['encrypted_data']),
                bytes.fromhex(udata['hmac_encrypted_data']),
                pin_func)

        # Expecting to return an encrypted aes-key with separate hmac
        assert len(encrypted_key) == AES_KEY_LEN_256 + (2*AES_BLOCK_LEN)
        assert len(hmac) == HMAC_SHA256_LEN

        # Cleanup session
        del sessions[ske]
        _cleanup_expired_sessions()

        # Return response
        return jsonify({'encrypted_key': encrypted_key.hex(),
                        'hmac': hmac.hex()})

    # NOTE: v2 is one concatentated field, base64-encoded
    def _complete_server_call_v2(pin_func, udata):
        assert 'data' in udata
        data = base64.b64decode(udata['data'].encode())
        assert len(data) > 37  # cke and counter and some encrypted payload

        cke = data[:33]
        replay_counter = data[33:37]
        encrypted_data = data[37:]
        e_ecdh_server = PINServerECDHv2(replay_counter, cke)
        encrypted_key = e_ecdh_server.call_with_payload(
                cke,
                encrypted_data,
                pin_func)

        # Expecting to return an encrypted aes-key with hmac appended
        assert len(encrypted_key) == AES_KEY_LEN_256 + (2*AES_BLOCK_LEN) + HMAC_SHA256_LEN

        # Return response
        return jsonify({'data': base64.b64encode(encrypted_key).decode()})

    def _complete_server_call(pin_func):
        try:
            # Get request data
            udata = json.loads(request.data)
            if 'data' in udata:
                return _complete_server_call_v2(pin_func, udata)
            return _complete_server_call_v1(pin_func, udata)

        except InvalidRequest as e:
            app.logger.error("Bad request: {}".format(e))
            abort(400)

        except Exception as e:
            app.logger.error("Error: {} {}".format(type(e), e))
            if app.logger.isEnabledFor(logging.DEBUG):
                app.logger.debug("Request body: {}".format(request.data))
            raise e

    @app.route('/get_pin', methods=['POST'])
    def get_pin_route():
        return _complete_server_call(PINDb.get_aes_key)

    @app.route('/set_pin', methods=['POST'])
    def set_pin_route():
        return _complete_server_call(PINDb.set_pin)

    return app


app = flask_server()
