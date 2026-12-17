"""Interactive initializer for the private, disposable login demo only."""
import getpass

import psycopg

from api.inputs import Problem
from ops.accounts import bootstrap, install, prompt


def main():
    try:
        with psycopg.connect() as db:
            install(db, local=True)
            print('합성 데이터 · 권한 관리자 access의 시험 전용 비밀번호를 설정하세요. 운영 비밀번호 사용 금지.')
            bootstrap(db, prompt(), local=True)
    except (RuntimeError, Problem, psycopg.Error, getpass.GetPassWarning, EOFError):
        raise SystemExit('계정 시험 환경 설정 실패: 대화형 터미널과 비밀번호 정책을 확인하세요.') from None


if __name__ == '__main__':
    main()
