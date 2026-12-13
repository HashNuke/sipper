defmodule Sipper.Registration do
  @moduledoc """
  Client registration state.

  Keeps the address of record, contact, Call-ID, last CSeq and granted expiry so
  a refresh or explicit removal reuses the same binding identity.
  """

  defstruct client: nil,
            aor: nil,
            registrar: nil,
            contact: nil,
            call_id: nil,
            cseq: 0,
            expires: 0,
            state: :active,
            response: nil

  @type t :: %__MODULE__{
          client: pid(),
          aor: binary(),
          registrar: binary(),
          contact: binary(),
          call_id: binary(),
          cseq: non_neg_integer(),
          expires: non_neg_integer(),
          state: :active | :inactive,
          response: Sipper.Message.t() | nil
        }
end
